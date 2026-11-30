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
// Credentials: the launcher reads a proxy from the environment at start, so an
// authenticated proxy URL has to live in `.env` to survive a restart. The profile
// patch holds the URL with userinfo stripped; `.env` holds it whole. This plugin
// does not change an existing `.env`'s mode — the file belongs to the user — and
// only a file it creates is written as 0600. A second copy in the credential
// store would add a sync failure mode without hiding anything the launcher must
// eventually read.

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
const MANAGED_KEYS = Object.freeze({
  http_proxy: 'HTTP_PROXY',
  https_proxy: 'HTTPS_PROXY',
  all_proxy: 'ALL_PROXY',
})

/** Form field to environment name, and back, for the proxy URL fields. */
const FIELD_ENV = Object.freeze({ httpProxy: 'http_proxy', httpsProxy: 'https_proxy', allProxy: 'all_proxy' })
const ENV_FIELD = Object.freeze({ http_proxy: 'httpProxy', https_proxy: 'httpsProxy', all_proxy: 'allProxy', no_proxy: 'noProxy' })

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

/**
 * The proxy values the launcher resolved at start, by environment name.
 *
 * A field the page does not own keeps whatever this supplies, so a proxy the
 * user exported for one scheme is never dropped by a save that touched another.
 *
 * @param environment - the launch environment snapshot.
 * @returns name to value for every proxy name something supplies.
 */
export function launchProxyValues(environment) {
  const values = {}
  for (const name of ['http_proxy', 'https_proxy', 'all_proxy', 'no_proxy']) {
    const hit = environment.get(name) ?? environment.get(name.toUpperCase())
    if (hit !== undefined) values[name] = hit.value
  }
  return values
}

function packageVersion() {
  try {
    return JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), 'package.json'), 'utf8')).version
  } catch {
    return '2.0.0'
  }
}

export function apply(ctx, config, internals = {}) {
  let proxySources = {}
  let launchValues = {}
  const editedFields = new Set()
  let running = false
  let dirty = false
  let disposed = false
  /** Disposer for the live policy installed by the last successful sync. */
  let disposePolicy
  /** Fingerprint of the installed environment, so an unchanged pass does not reinstall. */
  let lastInstalled = ''

  const valuesOf = () => ({
    enabled: Boolean(read(config.enabled, true)),
    httpProxy: String(read(config.httpProxy, '')),
    httpsProxy: String(read(config.httpsProxy, '')),
    allProxy: String(read(config.allProxy, '')),
    noProxy: String(read(config.noProxy, '')),
  })

  let lastSeen = shadowOf(valuesOf())

  const report = (status) => {
    try {
      config.envSync?.[VOLATILE_WRITE]?.(status)
    } catch {
      // A page that cannot be told still beats throwing from a background sync.
    }
  }

  /**
   * Fields the page owns: the ones it changed this session, plus the ones the
   * profile already holds a value for. A non-empty config value survives a
   * restart, which is what lets a saved proxy keep applying without revisiting
   * the page — the form's value outranks whatever the launch environment had.
   */
  const ownedProxyFields = () => {
    const owned = new Set(editedFields)
    const values = valuesOf()
    for (const field of Object.keys(FIELD_ENV)) if (values[field] !== '') owned.add(field)
    if (values.noProxy !== '') owned.add('noProxy')
    return owned
  }

  /**
   * The environment to install: the page's value where it owns a field, and
   * whatever the launch environment supplied otherwise. Building it from the
   * page alone would drop a proxy exported for a scheme the form never touched,
   * and the shipped resolver would then send that scheme through another one.
   */
  const installEnv = () => {
    const values = valuesOf()
    const owned = ownedProxyFields()
    const env = {}
    for (const [field, name] of Object.entries(FIELD_ENV)) {
      env[name] = owned.has(field) ? values[field] : (launchValues[name] ?? '')
    }
    env.no_proxy = owned.has('noProxy') ? values.noProxy : (launchValues.no_proxy ?? '')
    return env
  }

  /**
   * Install the current effective policy over the launcher's.
   *
   * The launcher installs once from the environment at start; this adds a newer
   * policy on top (and restores the previous one when settings change again or
   * the plugin unloads). A CIDR entry only exists in this layer, and a saved
   * value only takes effect here on the next start — the launcher alone would
   * have read the environment and ignored the page's `.env` write.
   */
  const installPolicy = async () => {
    const values = valuesOf()
    const enabled = values.enabled
    const owned = ownedProxyFields()
    const env = enabled ? installEnv() : {}
    const anyProxy = env.http_proxy !== '' || env.https_proxy !== '' || env.all_proxy !== ''
    // "Direct" is the page's answer whenever it supplies no proxy: the switch is
    // off, or it owns a proxy field yet every scheme is now empty (the user
    // cleared them). Without this the launcher's env-supplied proxy would keep
    // routing. A page that owns no proxy field and supplies none is different:
    // there is nothing to install, so the launcher's own policy is left alone.
    const ownsUrl = PROXY_FIELDS.some(({ field }) => owned.has(field))
    const direct = !enabled || (ownsUrl && !anyProxy)
    const wanted = direct ? 'direct' : JSON.stringify(env)
    // Two passes run at start (the mount effect and the launch-environment
    // inject). Reinstalling an identical policy would only churn a dispatcher.
    if (disposePolicy !== undefined && wanted === lastInstalled) return
    if (disposePolicy !== undefined) {
      const previous = disposePolicy
      disposePolicy = undefined
      await previous()
    }
    lastInstalled = ''
    if (!direct && !anyProxy) return
    // A test can observe what the live policy was built from without touching a
    // process-wide dispatcher; production leaves this undefined.
    const install = internals.installPolicy ?? installCidrProxy
    const dispose = await install(env, {
      direct,
      report: (message) => ctx.logger?.warn?.(`dsh-proxy-enhance: ${message}`),
    })
    if (disposed) {
      // The plugin unloaded while the dispatcher was being built.
      await dispose()
      return
    }
    disposePolicy = dispose
    lastInstalled = wanted
  }

  const syncAll = async () => {
    if (running) {
      dirty = true
      return
    }
    running = true
    try {
      const values = valuesOf()
      const owned = ownedProxyFields()
      const overlay = ownershipOverlay(values, owned)

      // Only owned fields reach the file. A field the page has never set keeps
      // whatever `.env` or the shell already supplied.
      let wrote = false
      if (Object.keys(overlay).length > 0) {
        const path = resolveWriteTarget(envPathOf(ctx))
        await withFileLock(path, async () => {
          const original = existsSync(path) ? readFileSync(path, 'utf8') : ''
          const next = rewriteEnv(original, overlay)
          if (next === original) return
          const exists = existsSync(path)
          // Never change the mode of a file the user already owns: their .env, their
          // rules. Only a file this plugin creates gets a private default, because
          // there is no existing choice to respect.
          const mode = exists ? statSync(path).mode & 0o777 : 0o600
          await writeFileAtomic(path, next, { mode, dirMode: 0o700 })
          wrote = true
        }, { waitMs: WRITE_WAIT_MS })
      }

      // `.env` is what a restart reads; the live policy is what this process
      // uses now, and the only place a CIDR entry takes effect. The two are
      // reported apart: the file is already committed here, so a policy failure
      // must not claim the save itself was lost.
      let liveFailure
      try {
        await installPolicy()
      } catch (error) {
        liveFailure = error?.message ?? String(error)
        ctx.logger?.warn?.(`dsh-proxy-enhance: live policy not installed: ${liveFailure}`)
      }

      lastSeen = shadowOf(valuesOf())
      // Name the exported proxy URLs whose value differs from the form: children
      // get the exported value for those, so the page should say so. `no_proxy` is
      // excluded because children follow the policy for it, not the export.
      const childConflicts = !values.enabled ? [] : Object.keys(proxySources).filter((name) => {
        if (proxySources[name] !== 'process' || name === 'no_proxy') return false
        const field = ENV_FIELD[name]
        return !(owned.has(field) && values[field] === (launchValues[name] ?? ''))
      })
      const persist = childConflicts.length > 0 ? `written: exported ${childConflicts.join(',')}` : 'written'
      const status = (liveFailure === undefined ? persist : `${persist} live-failed: ${liveFailure}`).trim()
      // Only announce when this pass changed the file or the live policy failed.
      // A redundant sync (two run at start) must not blank the last status.
      if (wrote || liveFailure !== undefined) report(status)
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

  // A shipped Settings service may load later; the child effect re-registers.
  ctx.inject(['settings'], (child) => {
    child.effect(() => child.settings.configure({ auto: false }, ctx.fiber))
  })

  // Where each proxy came from, and what it resolved to. Running sync again here
  // covers two cases the first pass cannot: a proxy exported in the shell is
  // still routed even though the page never saw it, and a value saved in a
  // previous session takes effect on this start without another visit.
  ctx.inject(['launchEnvironment'], (child) => {
    child.effect(() => {
      proxySources = launchProxySources(child.launchEnvironment)
      launchValues = launchProxyValues(child.launchEnvironment)
      void syncAll()
      return () => {
        proxySources = {}
        launchValues = {}
      }
    }, 'dsh-proxy-enhance: launch environment')
  })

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