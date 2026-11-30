// CIDR support for the no_proxy bypass list.
//
// The launcher-side matcher in @deepseek-ai/dsh-http-proxy compares hostnames as
// suffixes only — its own README says CIDR "is not matched", so `10.0.0.0/8`
// and `192.168.0.0/16` are silently inert there. An operating system's bypass
// list routinely carries exactly those entries, which makes copying one into
// `no_proxy` look like it worked while every private address is still proxied.
//
// This module answers the one question the official matcher cannot: does this
// host fall inside one of the configured ranges? It is pure and transport-free,
// so it is testable without a network.
//
// IPv6 is kept as an eight-group array rather than packed into numbers: 128 bits
// do not fit a double, and an earlier bit-shifting version silently matched the
// wrong addresses because JavaScript masks are 32-bit wide.

/** An IPv4 range carries a 32-bit `value`; an IPv6 range carries eight 16-bit `groups`. */
export function parseCidr(entry) {
  const text = String(entry ?? '').trim()
  if (text === '') return undefined
  const slash = text.indexOf('/')
  if (slash === -1) return undefined

  // A trailing `:port` qualifies the range the way the official matcher's own
  // `host:port` entries do. It must be recognised rather than dropped: silently
  // ignoring the whole entry would leave the user believing it applied.
  const prefixStart = slash + 1
  const portAt = text.indexOf(':', prefixStart)
  const prefixText = portAt === -1 ? text.slice(prefixStart) : text.slice(prefixStart, portAt)
  let port
  if (portAt !== -1) {
    const portText = text.slice(portAt + 1)
    if (!/^\d{1,5}$/.test(portText)) return undefined
    port = Number.parseInt(portText, 10)
    if (port < 1 || port > 65535) return undefined
  }
  if (!/^\d{1,3}$/.test(prefixText)) return undefined
  const bits = Number.parseInt(prefixText, 10)

  const base = text.slice(0, slash)
  if (base.includes(':')) {
    if (bits > 128) return undefined
    const groups = parseIpv6(base)
    return groups === undefined ? undefined : { family: 6, groups, bits, port }
  }
  if (bits > 32) return undefined
  const value = parseIpv4(base)
  return value === undefined ? undefined : { family: 4, value, bits, port }
}

/** Parse a dotted-quad IPv4 address into its 32-bit number. */
export function parseIpv4(text) {
  const parts = String(text ?? '').split('.')
  if (parts.length !== 4) return undefined
  let value = 0
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return undefined
    const octet = Number.parseInt(part, 10)
    if (octet > 255) return undefined
    value = value * 256 + octet
  }
  return value
}

/**
 * Parse an IPv6 address into its eight 16-bit groups.
 *
 * Handles `::` compression and a trailing dotted-quad (`::ffff:127.0.0.1`).
 * A zone suffix is rejected rather than guessed at: it names an interface on
 * this machine and never appears in a bypass decision.
 *
 * @param text - the address, bracketed or not.
 * @returns the eight groups, or undefined when the text is not IPv6.
 */
export function parseIpv6(text) {
  let source = String(text ?? '').trim()
  if (source.indexOf('%') !== -1) return undefined
  if (source.startsWith('[') && source.endsWith(']')) source = source.slice(1, -1)
  if (!source.includes(':')) return undefined
  if (source.split('::').length > 2) return undefined

  // A trailing dotted-quad is two hexadecimal groups written in decimal.
  const tailGroups = []
  let body = source
  const lastColon = source.lastIndexOf(':')
  const tail = source.slice(lastColon + 1)
  if (tail.includes('.')) {
    const v4 = parseIpv4(tail)
    if (v4 === undefined) return undefined
    tailGroups.push((v4 >>> 16) & 0xffff, v4 & 0xffff)
    body = source.slice(0, lastColon)
  }

  const [headText, restText] = body.includes('::') ? body.split('::') : [body, undefined]
  const toGroups = (part) => {
    if (part === undefined || part === '') return []
    const out = []
    for (const group of part.split(':')) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return undefined
      out.push(Number.parseInt(group, 16))
    }
    return out
  }
  const head = toGroups(headText)
  const rest = toGroups(restText)
  if (head === undefined || rest === undefined) return undefined

  if (restText === undefined) {
    const all = [...head, ...tailGroups]
    return all.length === 8 ? all : undefined
  }
  // `::` absorbs the zero groups needed to reach eight; it must cover at least one.
  const fill = 8 - head.length - rest.length - tailGroups.length
  if (fill < 1) return undefined
  return [...head, ...new Array(fill).fill(0), ...rest, ...tailGroups]
}

/**
 * Whether a host falls inside a parsed range.
 *
 * An IPv4-mapped address (`::ffff:a.b.c.d`, which `URL` produces for a bracketed
 * literal) is unwrapped first, so an IPv4 range also covers its mapped spelling.
 *
 * @param range - a value from {@link parseCidr}.
 * @param host - a URL hostname, bracketed or not.
 * @returns true when the host is inside the range.
 */
export function cidrContains(range, host, port) {
  const text = String(host ?? '').replace(/^\[|\]$/g, '')
  if (text === '' || range === undefined) return false
  // A range may name one port; the caller passes the URL's effective port.
  if (range.port !== undefined && String(range.port) !== String(port)) return false

  if (!text.includes(':')) {
    if (range.family !== 4) return false
    const value = parseIpv4(text)
    return value === undefined ? false : matchesIpv4(range, value)
  }

  const groups = parseIpv6(text)
  if (groups === undefined) return false
  // `::ffff:a.b.c.d` — six zero groups, then `ffff`, then the IPv4 pair.
  const mapped = range.family === 4
    && groups.slice(0, 5).every((group) => group === 0)
    && groups[5] === 0xffff
  if (mapped) return matchesIpv4(range, groups[6] * 0x10000 + groups[7])
  if (range.family !== 6) return false
  return matchesGroups(range, groups)
}

/** Compare a 32-bit address against an IPv4 range. */
function matchesIpv4(range, candidate) {
  if (range.bits === 0) return true
  if (range.bits === 32) return candidate === range.value
  // Build the mask as an unsigned 32-bit value; a shift by 32 is a no-op in JS,
  // which is why /32 is answered above instead of falling through here.
  const mask = (0xffffffff << (32 - range.bits)) >>> 0
  return ((candidate & mask) >>> 0) === ((range.value & mask) >>> 0)
}

/** Compare eight 16-bit groups against an IPv6 range, prefix bit by prefix bit. */
function matchesGroups(range, candidate) {
  let remaining = range.bits
  for (let i = 0; i < 8 && remaining > 0; i += 1) {
    if (remaining >= 16) {
      if (candidate[i] !== range.groups[i]) return false
      remaining -= 16
      continue
    }
    // A partial group: compare only its high bits, keeping the mask 16-bit wide.
    const mask = (0xffff << (16 - remaining)) & 0xffff
    if ((candidate[i] & mask) !== (range.groups[i] & mask)) return false
    remaining = 0
  }
  return true
}

/**
 * Whether a host is inside any CIDR entry of a bypass list.
 *
 * Non-CIDR entries are ignored here: the official matcher already owns suffix
 * and `*` handling, and duplicating it would risk the two disagreeing.
 *
 * @param noProxy - the raw bypass list.
 * @param host - a URL hostname.
 * @returns true when the host must bypass the proxy.
 */
export function bypassesByCidr(noProxy, host, port) {
  for (const raw of String(noProxy ?? '').split(/[,\s]+/)) {
    const range = parseCidr(raw)
    if (range === undefined) continue
    if (cidrContains(range, host, port)) return true
  }
  return false
}