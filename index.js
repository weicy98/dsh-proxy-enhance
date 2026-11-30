// Host half: owns the proxy settings and makes a saved change take effect.
//
// Four rules shape this file:
//
// 1. The launcher resolves the Harness home itself (`configured → $DSH_HOME →
//    ~/.dsh`) and only then reads `<home>/.env`. Guessing that path from
//    `process.env` writes a file the launcher never reads, so the home comes
//    from `profileContext.home`, falling back to the shared resolver.
// 2. The form owns only the fields the user actually edited. A proxy exported
//    by the shell, or written into `.env` by hand, keeps working until the user
//    takes that field over in the form — which is what the page says.
// 3. A write that did not happen is reported, not logged. The outcome lands in
//    the volatile `envSync` field the page renders, so "saved" never claims
//    "persisted" when it did not.
// 4. A saved change applies immediately, and `.env` is what survives a restart.
//    The live policy is re-installed from the saved values through
//    `installCidrProxy`, which reuses the official resolution and adds CIDR
//    bypass matching the launcher-side matcher cannot express.
//
// Credentials: the launcher reads a proxy from the environment at start, so
// an authenticated proxy URL has to live in `.env` to survive a restart.
// The page holds the complete URL (userinfo included) in the profile patch, the
// file is written with mode 0600, and the page warns that it is plaintext. A
// second copy in the credential store would add a sync failure mode without
// hiding anything the launcher must eventually read.

import { existsSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import z from '@deepseek-ai/schemastery'
import { withFileLock, writeFileAtomic } from '@deepseek-ai/dsh-atomic-write'
import { resolveDshHome } from '@deepseek-ai/dsh-home-paths'
import { cidrEntriesOf, installCidrProxy } from './route.js'
import {
  ownershipOverlay,
  PROXY_FIELDS,
  readEnv,
  rewriteEnv,
} from './env.js'

export const name = 'dsh-proxy-enhance'

/**
 * The page's source of truth. `envSync` is Host-written: it carries the outcome
 * of the last `.env` write and policy install so the page can show a failure it
 * did not cause.
 */
export const Config = z.object({
  enabled: z.boolean().default(true).volatile(),
  httpProxy: z.string().default('').volatile(),
  httpsProxy: z.string().default('').volatile(),
  allProxy: z.string().default('').volatile(),
  noProxy: z.string().default('').volatile(),
  envSync: z.string().default('').volatile()
    .description('Outcome of the last save: empty, "written", or "failed: <reason>".'),
})

const SETTINGS_NAMESPACE = 'proxy-enhance'
const VOLATILE_WRITE = Symbol.for('cosmokit.volatile.write')
const WRITE_WAIT_MS = 5_000
/** A proxy URL that carries userinfo, which must never land in a shared file mode. */
const AUTHORITY_USERINFO = /^[a-zA-Z][\w+.-]*:\/\/[^/?#]*@/

const MANAGED_KEYS = Object.freeze({
  http_proxy: 'HTTP_PROXY',
  https_proxy: 'HTTPS_PROXY',
  all_proxy: 'ALL_PROXY',
})

/** Read one volatile field, falling back when it is absent or unreadable. */
const read = (field, fallback) => {
  try {
    const value = field?.get?.()
    return value === undefined || value === null ? fallback : value
  } catch {
    return fallback
  }
}

/**
 * Resolve the file the launcher really reads.
 *
 * @param ctx - the plugin context.
 * @returns absolute path of the Harness home's `.env`.
 */
export function envPathOf(ctx) {
  const home = ctx.profileContext?.home ?? resolveDshHome()
  return join(home, '.env')
}

/**
 * The path a write should really touch.
 *
 * A `.env` is sometimes a symlink into a dotfiles repo. Resolving it means the
 * rename replaces the referent's content instead of turning the user's link
 * into a regular file, which would silently detach their dotfiles checkout.
 *
 * @param path - the configured `.env` path.
 * @returns the real file path to write.
 */
export function resolveWriteTarget(path) {
  try {
    return realpathSync(path)
  } catch {
    return path
  }
}

/**
 * The proxy environment names the launcher resolved at start, by scheme.
 *
 * Reads the launcher's frozen snapshot rather than `process.env`: the snapshot
 * knows whether a value was exported (`process`) or came from a `.env` file
 * (`user-env`), which is the difference between "the form owns this" and
 * "something else already does".
 *
 * @param environment - the launch environment snapshot.
 * @returns one entry per proxy name that something supplies.
 */
export function launchProxySources(environment) {
  const sources = {}
  for (const name of ['http_proxy', 'https_proxy', 'all_proxy', 'no_proxy']) {
    const hit = environment.get(name) ?? environment.get(name.toUpperCase())
    if (hit !== undefined) sources[name] = hit.source
  }
  return sources
}

function packageVersion() {
  try {
    return JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'package.json'), 'utf8')).version
  } catch {
    return '2.0.0'
  }
}

export function apply(ctx, config) {
  // A shipped Settings service may load later; the child effect re-registers.
  ctx.inject(['settings'], (child) => {
    child.effect(() => child.settings.configure({ auto: false }, ctx.fiber))
  })

  // Where each proxy came from, so the page can say "a proxy you exported is
  // still in force" instead of implying the form is the only source.
  let proxySources = {}
  ctx.inject(['launchEnvironment'], (child) => {
    child.effect(() => {
      proxySources = launchProxySources(child.launchEnvironment)
      return () => {
        proxySources = {}
      }
    }, 'dsh-proxy-enhance: launch sources')
  })

  const valuesOf = () => ({
    enabled: Boolean(read(config.enabled, true)),
    httpProxy: String(read(config.httpProxy, '')),
    httpsProxy: String(read(config.httpsProxy, '')),
    allProxy: String(read(config.allProxy, '')),
    noProxy: String(read(config.noProxy, '')),
  })

  const editedFields = new Set()
  let lastSeen = shadowOf(valuesOf())
  let running = false
  let dirty = false
  let disposed = false
  /** Disposer for the live policy installed by the last successful save. */
  let disposePolicy

  const report = (status) => {
    try {
      config.envSync?.[VOLATILE_WRITE]?.(status)
    } catch {
      // A page that cannot be told still beats throwing from a background sync.
    }
  }

  /**
   * Install the saved values as the live policy.
   *
   * The launcher's own install (from `.env` at start) is left alone: this adds a
   * newer policy on top and restores the previous one when the settings change
   * again or the plugin unloads, so the process never carries two answers.
   */
  const installPolicy = async (values) => {
    if (disposePolicy !== undefined) {
      const previous = disposePolicy
      disposePolicy = undefined
      await previous()
    }
    if (!values.enabled) return
    const env = {
      http_proxy: values.httpProxy,
      https_proxy: values.httpsProxy,
      all_proxy: values.allProxy,
      no_proxy: values.noProxy,
    }
    if (env.http_proxy === '' && env.https_proxy === '' && env.all_proxy === '') return
    const dispose = await installCidrProxy(env, {
      report: (message) => ctx.logger?.warn?.(`dsh-proxy-enhance: ${message}`),
    })
    if (disposed) {
      // The plugin unloaded while the dispatcher was being built.
      await dispose()
      return
    }
    disposePolicy = dispose
  }

  const syncAll = async () => {
    if (running) {
      dirty = true
      return
    }
    running = true
    try {
      const values = valuesOf()
      const overlay = ownershipOverlay(values, editedFields)

      // Nothing owned means the form is showing inherited values: leave the file
      // and the live policy exactly as the launcher set them up.
      if (Object.keys(overlay).length === 0) {
        report('')
        return
      }

      const path = resolveWriteTarget(envPathOf(ctx))
      await withFileLock(path, async () => {
        const original = existsSync(path) ? readFileSync(path, 'utf8') : ''
        const next = rewriteEnv(original, overlay)
        if (next === original) return
        const existing = existsSync(path) ? statSync(path).mode & 0o777 : 0
        // A file that now carries proxy credentials must not stay group- or
        // world-readable. Without one, the mode the user chose is preserved:
        // silently chmod-ing someone's dotfile is its own surprise.
        const sensitive = Object.values(overlay).some((value) =>
          typeof value === 'string' && AUTHORITY_USERINFO.test(value))
        const mode = sensitive ? (existing & 0o600) || 0o600 : existing || 0o600
        await writeFileAtomic(path, next, { mode, dirMode: 0o700 })
      }, { waitMs: WRITE_WAIT_MS })

      // `.env` is what a restart reads; the live policy is what this process
      // uses now. A CIDR entry only works through the latter. The two are
      // reported apart: the file is already committed here, so a policy failure
      // must not claim the save itself was lost.
      const exported = Object.keys(proxySources).filter((name) => proxySources[name] === 'process')
      const persist = exported.length > 0 ? `written: exported ${exported.join(',')}` : 'written'
      let liveFailure
      try {
        await installPolicy(values)
      } catch (error) {
        liveFailure = error?.message ?? String(error)
        ctx.logger?.warn?.(`dsh-proxy-enhance: live policy not installed: ${liveFailure}`)
      }

      lastSeen = shadowOf(valuesOf())
      report(liveFailure === undefined ? persist : `${persist} live-failed: ${liveFailure}`)
    } catch (error) {
      const reason = error?.message ?? String(error)
      ctx.logger?.warn?.(`dsh-proxy-enhance: save failed: ${reason}`)
      // Nothing was committed: the file, the policy, and the form all still hold
      // the previous values.
      report(`failed: ${reason}`)
    } finally {
      running = false
      if (dirty && !disposed) {
        dirty = false
        void syncAll()
      }
    }
  }

  ctx.effect(() => {
    void syncAll()
    const offSettings = ctx.on('settings/document-updated', (namespace) => {
      if (namespace !== SETTINGS_NAMESPACE) return
      const current = shadowOf(valuesOf())
      for (const field of Object.keys(current)) {
        if (current[field] === lastSeen[field]) continue
        if (field === 'enabled') {
          // The switch is the user's "stop using a proxy" action, so it takes
          // over every proxy field at once.
          for (const { field: name } of PROXY_FIELDS) editedFields.add(name)
          continue
        }
        editedFields.add(field)
      }
      lastSeen = current
      void syncAll()
    })
    return () => {
      disposed = true
      offSettings?.()
      const pending = disposePolicy
      disposePolicy = undefined
      void pending?.()
    }
  })

  // Exposed for tests and for a Host-side tool: the sources the page reads and
  // where the file lives, without any credential the page must not reveal.
  ctx.provide('dsh-proxy-enhance/state', {
    values: valuesOf,
    sources: () => ({ ...proxySources }),
    exported: () => Object.keys(proxySources).filter((name) => proxySources[name] === 'process'),
    cidr: () => cidrEntriesOf(valuesOf().noProxy),
    path: () => envPathOf(ctx),
  })
}

/** Comparable snapshot of the fields a change is detected against. */
function shadowOf(values) {
  return {
    enabled: String(values.enabled),
    httpProxy: values.httpProxy,
    httpsProxy: values.httpsProxy,
    allProxy: values.allProxy,
    noProxy: values.noProxy,
  }
}

export const version = packageVersion()