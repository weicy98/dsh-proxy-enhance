// Pure helpers for reading and rewriting the launcher's proxy environment.
//
// The launcher reads `$DSH_HOME/.env` with node:util's `parseEnv`, whose grammar
// has no escape mechanism at all: a value is either bare, or wrapped in one pair
// of single or double quotes. That silence is what makes hand-rolled quoting
// dangerous — `'it'\''s'` reads back as `it`, and a quote followed by a newline
// forges an extra assignment. Every value written here therefore goes through
// `encodeEnvValue`, which only returns a spelling that `parseEnv` was just shown
// to read back byte for byte, and refuses the rest instead of corrupting it.
//
// Kept free of Harness imports so a plain node script can exercise it.

import { parseEnv } from 'node:util'

export const MANAGED_KEYS = Object.freeze({
  http_proxy: 'HTTP_PROXY',
  https_proxy: 'HTTPS_PROXY',
  all_proxy: 'ALL_PROXY',
  no_proxy: 'NO_PROXY',
})

/** Proxy-bearing fields in form order, with the environment name each one owns. */
export const PROXY_FIELDS = Object.freeze([
  Object.freeze({ field: 'httpProxy', lower: 'http_proxy' }),
  Object.freeze({ field: 'httpsProxy', lower: 'https_proxy' }),
  Object.freeze({ field: 'allProxy', lower: 'all_proxy' }),
])

const ASSIGNMENT = /^(\s*)(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$/

/**
 * Encode one value as an assignment body `parseEnv` reads back exactly.
 *
 * Bare first (the common case, and the form a human would write), then single
 * quotes for values a bare one cannot carry verbatim — a `#` starts a comment,
 * and edge whitespace is dropped. A bare candidate is never accepted when it
 * spans lines: that spelling is how one value forges a second assignment.
 *
 * @param text - the value to encode.
 * @returns the assignment body, or `undefined` when this grammar cannot
 *   express it (a carriage return, which `parseEnv` normalises away).
 */
export function encodeEnvValue(text) {
  const value = String(text ?? '')
  const quoted = [`'${value}'`, `"${value}"`]
  for (const candidate of [value, ...quoted]) {
    if (candidate.includes('\n') && candidate === value) continue
    let parsed
    try {
      parsed = parseEnv(`K=${candidate}\n`)
    } catch {
      continue
    }
    // Exactly one key must come back, and it must equal the value: anything else
    // means this candidate either truncated the value or injected a second key.
    if (parsed.K === value && Object.keys(parsed).length === 1) return candidate
  }
  return undefined
}

/** Read KEY=VALUE pairs, ignoring comments and blank lines. */
export function readEnv(text) {
  const source = String(text ?? '').replace(/^\uFEFF/, '')
  if (source === '') return {}
  try {
    return { ...parseEnv(source) }
  } catch {
    // A file the launcher itself would refuse to parse still has to be readable
    // here, or the plugin could never report it, let alone leave it alone.
    // Best effort: the longest quoted prefix a line can still name, else the rest.
    const result = {}
    for (const line of source.split(/\r?\n/)) {
      const match = ASSIGNMENT.exec(line)
      if (!match) continue
      const raw = match[3].trim()
      const quote = raw[0] === '"' || raw[0] === "'" ? raw[0] : undefined
      if (quote === undefined) {
        result[match[2]] = raw
        continue
      }
      const close = raw.lastIndexOf(quote)
      result[match[2]] = close > 0 ? raw.slice(1, close) : raw.slice(1)
    }
    return result
  }
}

/**
 * Rewrite only the keys the overlay names, leaving every other line untouched.
 *
 * A key is rewritten in place with its own leading whitespace and `export`
 * prefix preserved, so a file a human maintains keeps its shape. An `undefined`
 * overlay value removes the key. A value the grammar cannot express throws
 * before anything is written, rather than silently landing a shorter value.
 *
 * @param text - the existing file content.
 * @param overlay - key to next value; `undefined` deletes the key.
 * @returns the complete next file content.
 * @throws RangeError when a value cannot be expressed in the `.env` grammar.
 */
export function rewriteEnv(text, overlay) {
  const source = String(text ?? '')
  // Keep the file's line endings: a `.env` a Windows editor wrote with CRLF must
  // not turn into LF on the first save, which would rewrite every line.
  const newline = source.includes('\r\n') ? '\r\n' : '\n'
  const lines = source === '' ? [] : source.split(/\r?\n/)
  const encoded = new Map()
  for (const [key, value] of Object.entries(overlay)) {
    if (value === undefined) continue
    const body = encodeEnvValue(value)
    if (body === undefined) {
      throw new RangeError(`value for ${key} cannot be written to .env (carriage return)`)
    }
    encoded.set(key, body)
  }

  const present = new Set()
  const out = []
  for (const line of lines) {
    const match = ASSIGNMENT.exec(line)
    if (!match || !Object.prototype.hasOwnProperty.call(overlay, match[2])) {
      out.push(line)
      continue
    }
    present.add(match[2])
    if (overlay[match[2]] === undefined) continue
    const prefix = match[1] + (line.slice(match[1].length).startsWith('export') ? 'export ' : '')
    out.push(`${prefix}${match[2]}=${encoded.get(match[2])}`)
  }

  // Avoid a stray blank line before appended keys when the file ends with newline.
  while (out.length > 0 && out[out.length - 1].trim() === '') out.pop()
  for (const [key, value] of Object.entries(overlay)) {
    if (present.has(key) || value === undefined) continue
    out.push(`${key}=${encoded.get(key)}`)
  }
  const joined = out.join(newline)
  return `${joined.replace(/(\r?\n)+$/, '')}${newline}`
}

/** Canonicalise a bypass list: trim, drop empties, dedupe case-insensitively. */
export function normalizeNoProxy(text) {
  const parts = String(text ?? '').split(/[,\s]+/).map((part) => part.trim()).filter(Boolean)
  const seen = new Set()
  const kept = []
  for (const part of parts) {
    const key = part.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    kept.push(part)
  }
  return kept.join(',')
}

/** Only http(s) proxy URLs are usable by the official launcher-side library. */
export function isValidProxyUrl(text) {
  const value = String(text ?? '').trim()
  if (value === '') return true
  try {
    const parsed = new URL(value)
    return parsed.protocol === 'http:' || parsed.protocol === 'https:'
  } catch {
    return false
  }
}

const AUTHORITY = /^([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^/?#]*)([\s\S]*)$/

/**
 * Split `scheme://userinfo@host` into a clean URL and its raw userinfo.
 *
 * Deliberately string surgery on the authority, not `URL` setters: the setters
 * re-encode, so `a%3Ab:pass` would come back as `a:b:pass` on the way in and a
 * password containing `@` would move the host. The userinfo is handed back
 * exactly as it stood, which makes `mergeRaw(clean, userinfo)` byte-identical
 * to the input for every value the user can type.
 *
 * @param value - a proxy URL, with or without userinfo.
 * @returns the userinfo-free URL and the raw userinfo (empty when absent).
 */
export function splitProxyUrl(value) {
  const text = String(value ?? '').trim()
  if (text === '') return { url: '', userinfo: '' }
  const match = AUTHORITY.exec(text)
  if (!match) return { url: text, userinfo: '' }
  const at = match[2].lastIndexOf('@')
  if (at === -1) return { url: text, userinfo: '' }
  return { url: match[1] + match[2].slice(at + 1) + match[3], userinfo: match[2].slice(0, at) }
}

/**
 * Build the lowercase/uppercase overlay written to `.env`. An empty proxy URL
 * removes the key. The bypass list survives disabling the proxy so a user does
 * not lose it when toggling off.
 *
 * A URL the launcher cannot use is refused rather than treated as empty: the
 * launcher skips such a value and connects direct, so writing "nothing" would
 * report success while silently disabling the proxy the user aimed at.
 *
 * @param values - the form values.
 * @returns one entry per managed name, `undefined` meaning "remove".
 * @throws RangeError when a proxy field holds a URL the launcher cannot use.
 */
export function buildOverlay(values) {
  const enabled = Boolean(values.enabled)
  const overlay = {}
  for (const { field, lower } of PROXY_FIELDS) {
    const value = String(values[field] ?? '').trim()
    if (value !== '' && !isValidProxyUrl(value)) {
      throw new RangeError(`${field} is not an http(s) proxy URL`)
    }
    const accepted = enabled && value !== '' ? value : undefined
    overlay[lower] = accepted
    overlay[MANAGED_KEYS[lower]] = accepted
  }
  const bypass = normalizeNoProxy(values.noProxy)
  const noProxy = bypass === '' ? undefined : bypass
  overlay.no_proxy = noProxy
  overlay.NO_PROXY = noProxy
  return overlay
}

/**
 * Decide which managed names this form owns, given which fields the user edited
 * and which names the file already holds.
 *
 * An untouched form is not authoritative: a proxy the user exported or wrote
 * into `.env` by hand keeps working, and the form shows it as unmanaged. Once a
 * field is edited, that field's two names are written from the form — including
 * a deliberate clear. Editing one field never reaches into another's names.
 *
 * @param values - the form values.
 * @param editedFields - field names the user has changed since load.
 * @returns the overlay to write; omitted fields are left alone.
 */
export function ownershipOverlay(values, editedFields) {
  const edited = new Set(editedFields)
  const full = buildOverlay(values)
  const overlay = {}
  for (const { field, lower } of PROXY_FIELDS) {
    if (!edited.has(field)) continue
    overlay[lower] = full[lower]
    overlay[MANAGED_KEYS[lower]] = full[MANAGED_KEYS[lower]]
  }
  if (edited.has('noProxy')) {
    overlay.no_proxy = full.no_proxy
    overlay.NO_PROXY = full.NO_PROXY
  }
  return overlay
}