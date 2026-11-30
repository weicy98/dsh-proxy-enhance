// The routing layer: one proxy policy, one dispatcher, CIDR included.
//
// DeepSeek Harness resolves the outbound proxy once at launch from the
// environment (`@deepseek-ai/dsh-http-proxy`) and installs it as undici's global
// dispatcher. That matcher compares hostnames as suffixes only: its README says
// CIDR "is not matched", and `10.0.0.0/8` or `192.168.0.0/16` in `no_proxy` are
// therefore inert — a copied system bypass list looks applied while every
// private address is still tunnelled.
//
// This module reuses that policy resolution verbatim and replaces exactly one
// decision: whether a URL bypasses the proxy. Everything else — how `ALL_PROXY`
// backs both schemes, how HTTPS falls back to the HTTP proxy, how a rejected
// SOCKS URL keeps its scheme direct, how loopback is always direct — stays with
// the official implementation, because a second copy of those rules would drift.
//
// The dispatcher is built the way the official one is built (per-origin
// `factory` choosing `ProxyAgent` or `Pool`), so HTTP/2 handling and connection
// pooling behave identically.

import { installProxyFromEnvironment, proxyRouteFor } from '@deepseek-ai/dsh-http-proxy'
// The matcher itself is not exported by that package; the CIDR half is ours and
// the suffix half is read back through the public route query below.
import { bypassesByCidr } from './cidr.js'

/** Names that carry a proxy URL; a bypass list alone is not a policy. */
const PROXY_URL_NAMES = Object.freeze(['http_proxy', 'https_proxy', 'all_proxy'])

/**
 * Build the env view one proxy policy resolves from.
 *
 * The launcher passes a `LaunchEnvironmentSnapshot`; this accepts the same shape
 * so the plugin can re-install a policy from the values the page just saved
 * without waiting for a restart.
 *
 * @param values - one entry per proxy name.
 * @returns the minimal `EnvLookup` that resolver expects.
 */
export function envLookup(values) {
  const table = values ?? {}
  return {
    get: (name) => {
      const value = table[name]
      return value === undefined || value === '' ? undefined : { value }
    },
  }
}

/**
 * Whether one URL bypasses the proxy.
 *
 * The official answer is authoritative for everything it already covers:
 * loopback, `*`, a suffix entry, and a `:port` qualifier. Only the ranges it
 * cannot express are added here, so the two can never contradict each other —
 * a CIDR hit can only turn a proxied route into a direct one, never the reverse.
 *
 * @param noProxy - the effective bypass list.
 * @param url - the request URL.
 * @param officialRoute - the route the official matcher chose for this URL.
 * @returns true when the request must go direct.
 */
export function bypassesWithCidr(noProxy, url, officialRoute) {
  if (officialRoute === undefined || officialRoute.proxied === false) return true
  // The effective port, spelled the way the official matcher spells it: an
  // omitted port means the scheme default, which a `10.0.0.0/8:443` entry matches.
  const port = url.port !== '' ? url.port : url.protocol === 'https:' ? '443' : '80'
  return bypassesByCidr(noProxy, url.hostname, port)
}

/**
 * Install a proxy policy whose bypass list also understands CIDR.
 *
 * Resolution, diagnostics, and the no-proxy fallbacks all come from the official
 * installer. The returned disposer restores the previous dispatcher, so a saved
 * change in the settings page can take effect immediately and a later change (or
 * an unload) can undo it without leaving two policies behind.
 *
 * @param values - proxy environment values to resolve from.
 * @param options - `report` receives one line per rejected value; `allowH2`
 *   mirrors the official dispatcher option and is unset by default.
 * @returns a disposer that restores the previous policy.
 */
export async function installCidrProxy(values, options = {}) {
  const report = options.report ?? (() => {})
  // A page-level "off" has to override a proxy the launcher read from the
  // environment, so it asks for a direct dispatcher explicitly. The hasProxy
  // guard below would otherwise leave the launcher's proxy in place.
  if (options.direct === true) {
    return installProxyFromEnvironment({ get: () => undefined }, report, options)
  }
  // A bypass list without any proxy to bypass is not a policy. Installing one
  // would replace whatever the launcher resolved with a direct-only dispatcher,
  // so the caller gets a no-op disposer instead of a silent proxy removal.
  const hasProxy = PROXY_URL_NAMES.some((name) => {
    const value = values?.[name]
    return typeof value === 'string' && value.trim() !== ''
  })
  if (!hasProxy) {
    report('no proxy URL configured; leaving the current policy in place')
    return async () => {}
  }

  // Resolve with the official installer first: it validates every URL, reports
  // rejections, and publishes the resolved policy through `proxyRouteFor`.
  const disposeOfficial = await installProxyFromEnvironment(envLookup(values), report, options)
  const noProxy = values?.no_proxy ?? values?.NO_PROXY ?? ''

  // Without a range in the list the official dispatcher is already correct, and
  // wrapping it would only add a layer that can disagree with it.
  if (!/\d+\.\d+\.\d+\.\d+\/|[0-9a-fA-F]*:[0-9a-fA-F:]*\//.test(noProxy)) return disposeOfficial

  try {
    const { getGlobalDispatcher, setGlobalDispatcher } = await import('undici')
    const previous = getGlobalDispatcher()
    const dispatcher = await createCidrDispatcher(noProxy)
    setGlobalDispatcher(dispatcher)
    return async () => {
      setGlobalDispatcher(previous)
      await dispatcher.close()
      await disposeOfficial()
    }
  } catch (error) {
    await disposeOfficial()
    report(`CIDR bypass could not be installed: ${error?.message ?? String(error)}`)
    throw error
  }
}

/**
 * Build an undici dispatcher that routes each origin by the resolved policy.
 *
 * Mirrors the official `createPolicyDispatcher`: a per-origin `factory` that
 * returns a `ProxyAgent` for a proxied origin and a `Pool` for a direct one.
 * The only difference is that a CIDR hit is treated as direct.
 *
 * @param noProxy - the bypass list, CIDR entries included.
 * @returns the dispatcher; the caller owns closing it.
 */
async function createCidrDispatcher(noProxy) {
  const { Agent, Pool, ProxyAgent } = await import('undici')
  return new Agent({
    factory(origin, passedOptions) {
      const url = new URL(origin.toString())
      const official = proxyRouteFor(url)
      if (bypassesWithCidr(noProxy, url, official)) {
        // What undici's own default factory builds for these options.
        return new Pool(origin, passedOptions)
      }
      return new ProxyAgent({ ...passedOptions, uri: official.proxy })
    },
  })
}

/**
 * Whether a bypass list carries a range the official matcher ignores.
 *
 * Used by the settings page to warn that an entry only works through this
 * plugin's live policy, not through a plain `no_proxy` reader such as `curl`.
 *
 * @param noProxy - the raw bypass list.
 * @returns the entries that are CIDR ranges.
 */
export function cidrEntriesOf(noProxy) {
  return String(noProxy ?? '')
    .split(/[,\s]+/)
    .map((entry) => entry.trim())
    .filter((entry) => entry !== '' && entry.includes('/') && /^[0-9a-fA-F:.]+\/\d{1,3}(:\d{1,5})?$/.test(entry))
}