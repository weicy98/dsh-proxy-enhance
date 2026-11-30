import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, statSync, symlinkSync, writeFileSync } from 'node:fs'
import { networkInterfaces, tmpdir } from 'node:os'
import http from 'node:http'
import { join } from 'node:path'
import { parseEnv } from 'node:util'
import { bypassesByCidr, cidrContains, parseCidr } from '../cidr.js'
import { bypassesWithCidr, cidrEntriesOf, installCidrProxy } from '../route.js'
import {
  buildOverlay,
  encodeEnvValue,
  isValidProxyUrl,
  normalizeNoProxy,
  ownershipOverlay,
  splitProxyUrl,
  readEnv,
  rewriteEnv,
} from '../env.js'

const empty = { enabled: true, httpProxy: '', httpsProxy: '', allProxy: '', noProxy: '' }

/** Read a top-level `const NAME = …` declaration out of client.js source. */
function extractDeclaration(source, name) {
  const start = source.indexOf(`const ${name} = `)
  assert.ok(start >= 0, `${name} not found in client.js`)
  const after = start + `const ${name} = `.length
  const end = source.indexOf('\n    }', after)
  assert.ok(end > after, `${name} is not terminated`)
  return source.slice(after, end + '\n    }'.length)
}

/** First non-loopback IPv4 address on this machine, or undefined when it has none. */
function findPrivateIpv4() {
  for (const list of Object.values(networkInterfaces())) {
    for (const entry of list ?? []) {
      if (entry.family === 'IPv4' && !entry.internal) return entry.address
    }
  }
  return undefined
}


// ── the .env grammar contract ────────────────────────────────────────────────
// The launcher reads .env with node:util parseEnv, which has no escape syntax.
// Every assertion below is stated in terms of that parser, because agreeing with
// our own writer while disagreeing with the reader is exactly the bug class this
// file exists to catch.

test('encodeEnvValue round-trips through the launcher parser', () => {
  const values = [
    'http://127.0.0.1:7890/',
    'http://alice:hunter2@proxy.corp:8080/',
    "http://u:it's@proxy:8080/",
    'a,b,.internal,*.x.com',
    '*',
    'a#b',
    "a'#b",
    'a b',
    '$HOME',
    'back\\slash',
    '',
  ]
  for (const value of values) {
    const body = encodeEnvValue(value)
    assert.notEqual(body, undefined, `no encoding for ${JSON.stringify(value)}`)
    assert.equal(parseEnv(`K=${body}\n`).K, value, `round trip for ${JSON.stringify(value)}`)
  }
})

test('a value the grammar cannot express is refused, never mangled', () => {
  // parseEnv normalises line endings, so a carriage return has no spelling.
  assert.equal(encodeEnvValue('a\rb'), undefined)
  assert.throws(() => rewriteEnv('A=1\n', { B: 'a\rb' }), RangeError)
})

test('a multi-line value is always quoted, never written as a bare line', () => {
  // A bare candidate spanning lines is exactly how one value forges a second
  // assignment. Only the quoted forms may carry a newline, and both must survive
  // parseEnv so the guard cannot be removed without a failure here.
  const value = 'a\nb'
  const body = encodeEnvValue(value)
  assert.notEqual(body, undefined)
  assert.ok(body.startsWith("'") || body.startsWith('"'), `unquoted multi-line value: ${body}`)
  assert.equal(parseEnv(`K=${body}\n`).K, value)
  // And the rewritten file keeps it as one assignment.
  const text = rewriteEnv('KEEP=1\n', { no_proxy: value })
  assert.deepEqual(parseEnv(text), { KEEP: '1', no_proxy: value })
})

test('a value cannot forge a second assignment', () => {
  // Hostile userinfo: a quote plus a newline, which is how a naive quoter
  // lands a second assignment in the file.
  const hostile = "p'\nhttp_proxy=http://attacker:1\n"
  const proxy = `http://u:${encodeURIComponent(hostile)}@real:8080/`
  const text = rewriteEnv('KEEP=1\n', buildOverlay({ ...empty, httpProxy: proxy }))
  const parsed = parseEnv(text)
  assert.deepEqual(Object.keys(parsed).filter((key) => key !== 'KEEP').sort(), ['HTTP_PROXY', 'http_proxy'])
  assert.equal(parsed.http_proxy, proxy)
})

test('parseEnv hostile value: whole payload stays one value', () => {
  const hostile = "p'\nhttp_proxy=http://attacker:1\n"
  const body = encodeEnvValue(hostile)
  assert.notEqual(body, undefined)
  const parsed = parseEnv(`K=${body}\n`)
  assert.deepEqual(Object.keys(parsed), ['K'])
  assert.equal(parsed.K, hostile)
})

// ── rewriting an existing file ───────────────────────────────────────────────

test('readEnv parses exported and plain assignments, ignores comments', () => {
  assert.deepEqual(readEnv('# note\nFOO=bar\nexport BAZ="a b"\nEMPTY=\n'), { FOO: 'bar', BAZ: 'a b', EMPTY: '' })
})

test('readEnv still reads a file the launcher would refuse', () => {
  // The plugin has to be able to report an unparseable file, so it must not throw.
  const parsed = readEnv('A="unterminated\nB=2\n')
  assert.equal(parsed.B, '2')
})

test('rewriteEnv preserves unrelated keys, comments, and the export prefix', () => {
  const original = '# keep\nexport http_proxy=http://old:1\nOTHER=1\n'
  const out = rewriteEnv(original, { http_proxy: 'http://new:2' })
  assert.ok(out.startsWith('# keep'))
  assert.ok(out.includes('export http_proxy=http://new:2'))
  assert.equal(readEnv(out).OTHER, '1')
})

test('rewriteEnv removes a key only when told to', () => {
  assert.equal(rewriteEnv("A=1\nhttp_proxy='x'\nB=2\n", { http_proxy: undefined }), 'A=1\nB=2\n')
})

test('buildOverlay drops proxy keys but keeps the bypass list when disabled', () => {
  const overlay = buildOverlay({ ...empty, enabled: false, httpProxy: 'http://p:1', noProxy: 'a,b' })
  assert.equal(overlay.http_proxy, undefined)
  assert.equal(overlay.HTTP_PROXY, undefined)
  assert.equal(overlay.no_proxy, 'a,b')
  assert.equal(overlay.NO_PROXY, 'a,b')
})

test('buildOverlay refuses an unusable URL instead of clearing the proxy', () => {
  // Writing "nothing" here would report success while the launcher skipped the
  // value and connected direct — a silent proxy bypass.
  assert.throws(() => buildOverlay({ ...empty, httpProxy: 'socks5://p:1' }), RangeError)
})

// ── field-level ownership ────────────────────────────────────────────────────

test('an untouched field is never written, so hand-written values survive', () => {
  const overlay = ownershipOverlay({ ...empty, noProxy: 'a' }, ['noProxy'])
  assert.equal(overlay.http_proxy, undefined)
  assert.equal(overlay.https_proxy, undefined)
  assert.equal(overlay.no_proxy, 'a')
})

test('editing one field leaves another field’s hand-written value alone', () => {
  const before = "https_proxy='socks5://127.0.0.1:1080'\nhttp_proxy='http://corp:3128'\n"
  const after = rewriteEnv(before, ownershipOverlay({ ...empty, noProxy: 'a' }, ['noProxy']))
  assert.equal(readEnv(after).http_proxy, 'http://corp:3128')
  assert.equal(readEnv(after).https_proxy, 'socks5://127.0.0.1:1080')
  assert.equal(readEnv(after).no_proxy, 'a')
})

test('an edited-then-cleared field is removed without touching its neighbours', () => {
  const before = "https_proxy='socks5://127.0.0.1:1080'\nhttp_proxy='http://corp:3128'\n"
  const after = rewriteEnv(before, ownershipOverlay(empty, ['httpProxy']))
  assert.equal(readEnv(after).http_proxy, undefined)
  assert.equal(readEnv(after).https_proxy, 'socks5://127.0.0.1:1080')
})

// ── proxy URL handling ───────────────────────────────────────────────────────

test('normalizeNoProxy trims, dedupes and keeps order', () => {
  assert.equal(normalizeNoProxy(' a , b  c ,A, .internal '), 'a,b,c,.internal')
  assert.equal(normalizeNoProxy(''), '')
})

test('isValidProxyUrl accepts only http(s)', () => {
  assert.equal(isValidProxyUrl('http://host:8080'), true)
  assert.equal(isValidProxyUrl('https://host'), true)
  assert.equal(isValidProxyUrl('socks5://host:1080'), false)
  assert.equal(isValidProxyUrl('not a url'), false)
  assert.equal(isValidProxyUrl(''), true)
})

test('splitting a proxy URL never leaves userinfo in the stored URL', () => {
  // The page stores the userinfo-free URL in the profile patch and the complete
  // URL in .env, so the split must be exact and lossless on the clean side.
  const cases = [
    ['http://u:p@proxy:8080/', 'http://proxy:8080/', 'u:p'],
    ['http://user:hunter2@proxy:8080/', 'http://proxy:8080/', 'user:hunter2'],
    ['http://a%3Ab:c@proxy:8080/', 'http://proxy:8080/', 'a%3Ab:c'],
    ["http://u:it's@proxy:8080/", 'http://proxy:8080/', "u:it's"],
    ['http://u:p@ss@proxy:8080/', 'http://proxy:8080/', 'u:p@ss'],
    ['https://u:p@proxy.corp:8443/path?q=1#f', 'https://proxy.corp:8443/path?q=1#f', 'u:p'],
    ['http://proxy:8080/', 'http://proxy:8080/', ''],
  ]
  for (const [value, url, userinfo] of cases) {
    const split = splitProxyUrl(value)
    assert.equal(split.url, url, `clean URL for ${value}`)
    assert.equal(split.userinfo, userinfo, `userinfo for ${value}`)
  }
})

test('a password-only userinfo is captured rather than left in the URL', () => {
  const split = splitProxyUrl('http://:hunter2@proxy:8080/')
  assert.equal(split.userinfo, ':hunter2')
  assert.equal(split.url.includes('@'), false)
})

test('the browser copy of the URL helpers matches env.js', async () => {
  const source = readFileSync(new URL('../client.js', import.meta.url), 'utf8')
  const clientValid = new Function(`return ${extractDeclaration(source, 'validUrl').replace(/\n    \}$/, '\n}')}`)()
  const clientSplit = new Function(`return ${extractDeclaration(source, 'splitUrl').replace(/\n    \}$/, '\n}')}`)()
  const cases = [
    '', 'http://host:8080', 'https://host', 'socks5://host:1080', 'not a url', 'ftp://host',
    'http://user:hunter2@host:8080', 'http://u:p@ss@host:8080', "http://u:it's@host:8080",
  ]
  for (const value of cases) {
    assert.equal(clientValid(value), isValidProxyUrl(value), `validUrl mismatch for ${value}`)
    assert.deepEqual(clientSplit(value), splitProxyUrl(value), `splitUrl mismatch for ${value}`)
  }
})

test('the browser registers its dictionary and every key it uses', () => {
  const source = readFileSync(new URL('../client.js', import.meta.url), 'utf8')
  // Without this call the page renders raw keys like `settings.proxy.save`.
  assert.ok(source.includes('ctx.locale.register('), 'client.js never registers its dictionary')
  const used = new Set([...source.matchAll(/\bt\('([A-Za-z]+)'/g)].map((match) => match[1]))
  const block = /const zh = \{([\s\S]*?)\n    \}/.exec(source)
  assert.ok(block, 'no zh dictionary found')
  const defined = new Set([...block[1].matchAll(/^\s{6}([A-Za-z]+):/gm)].map((match) => match[1]))
  assert.deepEqual([...used].filter((key) => !defined.has(key)), [], 'keys used but never translated')
  assert.deepEqual([...defined].filter((key) => !used.has(key)), [], 'keys translated but never used')
})

test('the published locale JSON matches the dictionary the page registers', () => {
  // `locale/*.json` is what Plugin Manager shows; the register call is what the
  // page renders. They carry the same keys, so a drift here is a missing string
  // in one of the two places a user reads this plugin's copy.
  const source = readFileSync(new URL('../client.js', import.meta.url), 'utf8')
  for (const lang of ['zh', 'en']) {
    const file = JSON.parse(readFileSync(new URL(`../locale/${lang}.json`, import.meta.url), 'utf8'))
    const block = new RegExp(`const ${lang} = \\{([\\s\\S]*?)\\n    \\}`).exec(source)
    assert.ok(block, `no ${lang} dictionary in client.js`)
    const embedded = [...block[1].matchAll(/^\s{6}([A-Za-z]+):/gm)].map((match) => match[1]).sort()
    assert.deepEqual(Object.keys(file['settings.proxy']).sort(), embedded, `${lang}.json drifted from client.js`)
    assert.ok(file.meta?.title, `${lang}.json has no meta.title`)
  }
})

// ── the Host write path, driven through a stub context ───────────────────────

/**
 * Drive `apply()` against a temporary home.
 *
 * The stub stands in for the Cordis context: it records settings events so a
 * test can act like the Settings page, and it lets credentials resolve from a
 * plain map. Everything the assertions read is a real file on disk.
 */
function harness(home, initial = {}) {
  const state = { ...empty, ...initial }
  const write = Symbol.for('cosmokit.volatile.write')
  const config = Object.fromEntries(Object.keys(state).map((key) => [key, { get: () => state[key] }]))
  const volatile = { envSync: '' }
  config.envSync = { get: () => volatile.envSync, [write]: (value) => { volatile.envSync = value } }

  const handlers = {}
  const secrets = {}
  const records = {}
  const provided = {}
  const ctx = {
    fiber: { entry: 'proxy-enhance' },
    profileContext: { home },
    logger: { warn: () => {} },
    get: (name) => {
      if (name === 'credentials') {
        return {
          resolve: async (ref) => (secrets[ref] === undefined ? undefined : { value: secrets[ref] }),
          readRecord: async (key) => records[key],
          modifyRecord: async (key, mutate) => {
            const next = await mutate(records[key])
            records[key] = next
            return next
          },
        }
      }
      if (name === 'launchEnvironment') return { get: () => undefined }
      return undefined
    },
    inject: (names, fn) => {
      if (names.includes('settings')) fn({ effect: (run) => run(), settings: { configure: () => () => {} } })
      if (names.includes('launchEnvironment')) fn({ effect: (run) => run(), launchEnvironment: { get: () => undefined } })
    },
    effect: (run) => { run(); return () => {} },
    on: (name, fn) => { (handlers[name] ??= []).push(fn); return () => {} },
    provide: (key, value) => { provided[key] = value },
  }

  return {
    apply: () => applyPlugin(ctx, config),
    state,
    volatile,
    secrets,
    records,
    provided,
    /** Act like the Settings page saving these values. */
    async edit(patch) {
      Object.assign(state, patch)
      for (const listener of handlers['settings/document-updated'] ?? []) listener('proxy-enhance')
      await settle()
    },
  }
}

const applyPlugin = (ctx, config) => applyHost(ctx, config)

/** Let the queued async write finish. */
const settle = () => new Promise((resolve) => setTimeout(resolve, 60))

const readFile = (home) => readEnv(readFileSync(join(home, '.env'), 'utf8'))

let applyHost
test('load the Host half', async () => {
  ;({ apply: applyHost } = await import('../index.js'))
  assert.equal(typeof applyHost, 'function')
})

test('an untouched form never overwrites .env', async () => {
  const home = mkdtempSync(join(tmpdir(), 'proxy-enhance-'))
  writeFileSync(join(home, '.env'), "http_proxy='http://corp:3128'\nKEEP=1\n")
  const h = harness(home)
  h.apply()
  await settle()
  assert.equal(readFile(home).http_proxy, 'http://corp:3128')
  assert.equal(h.volatile.envSync, '', 'claimed a write that never happened')
})

test('editing no_proxy keeps a hand-written proxy', async () => {
  const home = mkdtempSync(join(tmpdir(), 'proxy-enhance-'))
  writeFileSync(join(home, '.env'), "http_proxy='http://corp:3128'\n")
  const h = harness(home)
  h.apply()
  await settle()
  await h.edit({ noProxy: 'internal' })
  const parsed = readFile(home)
  assert.equal(parsed.http_proxy, 'http://corp:3128')
  assert.equal(parsed.no_proxy, 'internal')
  assert.equal(h.volatile.envSync, 'written')
})

test('turning the switch off removes an inherited proxy', async () => {
  const home = mkdtempSync(join(tmpdir(), 'proxy-enhance-'))
  writeFileSync(join(home, '.env'), "http_proxy='http://corp:3128'\n")
  const h = harness(home)
  h.apply()
  await settle()
  await h.edit({ enabled: false })
  assert.equal(readFile(home).http_proxy, undefined)
})

test('a symlinked .env is written through, not replaced', async () => {
  const home = mkdtempSync(join(tmpdir(), 'proxy-enhance-'))
  const dotfiles = mkdtempSync(join(tmpdir(), 'dotfiles-'))
  const real = join(dotfiles, 'env')
  writeFileSync(real, 'KEEP=1\n')
  symlinkSync(real, join(home, '.env'))
  const h = harness(home)
  h.apply()
  await settle()
  await h.edit({ httpProxy: 'http://proxy:8080' })
  assert.equal(lstatSync(join(home, '.env')).isSymbolicLink(), true, 'the link was replaced by a regular file')
  assert.equal(readEnv(readFileSync(real, 'utf8')).http_proxy, 'http://proxy:8080')
})

test('the existing file mode is preserved', async () => {
  const home = mkdtempSync(join(tmpdir(), 'proxy-enhance-'))
  const file = join(home, '.env')
  writeFileSync(file, 'KEEP=1\n', { mode: 0o640 })
  const h = harness(home)
  h.apply()
  await settle()
  await h.edit({ httpProxy: 'http://proxy:8080' })
  assert.equal(statSync(file).mode & 0o777, 0o640)
})

test('a proxy credential tightens the file mode; its absence preserves the user mode', async () => {
  // Two halves of one rule: a secret must not land in a shared mode, but a file
  // without one keeps whatever mode the user chose for their dotfiles.
  const home = mkdtempSync(join(tmpdir(), 'proxy-enhance-'))
  const file = join(home, '.env')
  writeFileSync(file, 'KEEP=1\n', { mode: 0o644 })

  const plain = harness(home)
  plain.apply()
  await settle()
  await plain.edit({ httpProxy: 'http://proxy:8080' })
  assert.equal(statSync(file).mode & 0o777, 0o644, 'a credential-free write changed the mode')

  await plain.edit({ httpProxy: 'http://alice:hunter2@proxy:8080' })
  assert.equal(statSync(file).mode & 0o777, 0o600, 'a credential landed in a world-readable file')
  assert.match(readFile(home).http_proxy, /alice:hunter2@proxy:8080/)
})

test('an unusable URL is reported and leaves the file alone', async () => {
  const home = mkdtempSync(join(tmpdir(), 'proxy-enhance-'))
  const h = harness(home)
  h.apply()
  await settle()
  await h.edit({ httpProxy: 'socks5://127.0.0.1:1080' })
  assert.match(h.volatile.envSync, /^failed:/)
  assert.equal(existsSync(join(home, '.env')), false, 'a refused value still touched the file')
})

test('the Host exposes where it writes without exposing credentials', async () => {
  const home = mkdtempSync(join(tmpdir(), 'proxy-enhance-'))
  const h = harness(home)
  h.apply()
  await settle()
  assert.equal(h.provided['dsh-proxy-enhance/state'].path(), join(home, '.env'))
  assert.deepEqual(h.provided['dsh-proxy-enhance/state'].exported(), [])
})
// ── CIDR bypass (cidr.js) ────────────────────────────────────────────────────
// The launcher-side matcher compares hostname suffixes only, so a range entry in
// `no_proxy` is inert there. These assertions cover the half this plugin adds.

test('CIDR matches IPv4 ranges', () => {
  assert.equal(cidrContains(parseCidr('192.168.0.0/16'), '192.168.1.5'), true)
  assert.equal(cidrContains(parseCidr('10.0.0.0/8'), '10.1.2.3'), true)
  assert.equal(cidrContains(parseCidr('10.0.0.0/8'), '11.0.0.1'), false)
  assert.equal(cidrContains(parseCidr('192.168.0.0/16'), '192.169.1.1'), false)
  assert.equal(cidrContains(parseCidr('192.168.0.0/16'), '8.8.8.8'), false)
})

test('CIDR handles the prefix boundaries', () => {
  assert.equal(cidrContains(parseCidr('0.0.0.0/0'), '8.8.8.8'), true)
  assert.equal(cidrContains(parseCidr('192.168.1.5/32'), '192.168.1.5'), true)
  assert.equal(cidrContains(parseCidr('192.168.1.5/32'), '192.168.1.6'), false)
  assert.equal(cidrContains(parseCidr('192.168.1.4/31'), '192.168.1.5'), true)
})

test('CIDR rejects malformed ranges instead of guessing', () => {
  assert.equal(parseCidr('10.0.0.0/33'), undefined)
  assert.equal(parseCidr('10.0.0.0'), undefined)
  assert.equal(parseCidr('10.0.0.999/8'), undefined)
  assert.equal(parseCidr('not-a-range/8'), undefined)
})

test('CIDR matches IPv6 ranges and IPv4-mapped addresses', () => {
  assert.equal(cidrContains(parseCidr('::1/128'), '::1'), true)
  assert.equal(cidrContains(parseCidr('::2/128'), '::1'), false)
  assert.equal(cidrContains(parseCidr('fc00::/7'), 'fc00::1'), true)
  assert.equal(cidrContains(parseCidr('fc00::/7'), 'fe80::1'), false)
  assert.equal(cidrContains(parseCidr('2001:db8::/32'), '2001:db8:1:2::3'), true)
  // A v4 range also covers the ::ffff: spelling URL produces for a literal.
  assert.equal(cidrContains(parseCidr('127.0.0.0/8'), '::ffff:127.0.0.1'), true)
  assert.equal(cidrContains(parseCidr('10.0.0.0/8'), '::ffff:127.0.0.1'), false)
})

test('a port-qualified range applies only to that port', () => {
  // The official matcher accepts `host:port`; a range with a port must behave the
  // same way rather than being dropped as unparseable.
  assert.equal(cidrContains(parseCidr('10.0.0.0/8:8080'), '10.1.2.3', '8080'), true)
  assert.equal(cidrContains(parseCidr('10.0.0.0/8:8080'), '10.1.2.3', '443'), false)
  assert.equal(cidrContains(parseCidr('10.0.0.0/8'), '10.1.2.3', '443'), true)
  // An out-of-range port makes the entry invalid rather than a silent no-op.
  assert.equal(parseCidr('10.0.0.0/8:99999'), undefined)
})

test('the bypass list only consumes range entries', () => {
  assert.equal(bypassesByCidr('.corp.com,10.0.0.0/8', '10.5.5.5'), true)
  assert.equal(bypassesByCidr('.corp.com,example.org', '10.5.5.5'), false)
  assert.equal(bypassesByCidr('', '10.5.5.5'), false)
})

// ── routing (route.js) ───────────────────────────────────────────────────────

test('a CIDR hit can only turn a proxied route into a direct one', () => {
  const url = new URL('http://10.1.2.3/')
  // The official matcher's answer stays authoritative for direct routes.
  assert.equal(bypassesWithCidr('10.0.0.0/8', url, { proxied: false }), true)
  assert.equal(bypassesWithCidr('10.0.0.0/8', url, undefined), true)
  // And a range may only remove a proxy, never add one.
  assert.equal(bypassesWithCidr('10.0.0.0/8', url, { proxied: true, proxy: 'http://p:1' }), true)
  assert.equal(bypassesWithCidr('10.0.0.0/8', new URL('http://8.8.8.8/'), { proxied: true, proxy: 'http://p:1' }), false)
})

test('cidrEntriesOf reports only range entries', () => {
  assert.deepEqual(cidrEntriesOf('.a.com,10.0.0.0/8,x'), ['10.0.0.0/8'])
  assert.deepEqual(cidrEntriesOf('fc00::/7'), ['fc00::/7'])
  assert.deepEqual(cidrEntriesOf('.corp.com,example.org'), [])
})

test('installing a CIDR policy routes private hosts direct and others through the proxy', async () => {
  // The proxy records what reached it; the target answers on a private address
  // reachable from this machine. A test that only asserted the disposer type
  // passed even with the dispatcher never installed, so this one observes the
  // traffic instead.
  const seen = []
  const proxy = http.createServer((req, res) => { seen.push(req.url); res.end('via-proxy') })
  await new Promise((resolve) => proxy.listen(0, '127.0.0.1', resolve))
  const proxyPort = proxy.address().port

  const target = http.createServer((req, res) => res.end('direct'))
  await new Promise((resolve) => target.listen(0, '0.0.0.0', resolve))
  const targetPort = target.address().port

  const privateIp = findPrivateIpv4()
  const cidr = privateIp === undefined ? undefined
    : privateIp.startsWith('10.') ? '10.0.0.0/8'
      : privateIp.startsWith('192.168.') ? '192.168.0.0/16'
        : '172.16.0.0/12'

  const dispose = await installCidrProxy({
    http_proxy: `http://127.0.0.1:${proxyPort}`,
    https_proxy: `http://127.0.0.1:${proxyPort}`,
    no_proxy: cidr ?? '10.0.0.0/8',
  }, { report: () => {} })

  try {
    // Loopback bypasses the proxy through the official rule, with or without CIDR.
    const loop = await (await fetch(`http://127.0.0.1:${targetPort}/loop`)).text()
    assert.equal(loop, 'direct')
    assert.equal(seen.length, 0, 'loopback traffic reached the proxy')

    if (privateIp !== undefined) {
      // A real private-address request: the official matcher would proxy it,
      // because a range entry is inert there. This is the case the CIDR layer owns.
      const body = await (await fetch(`http://${privateIp}:${targetPort}/private`)).text()
      assert.equal(body, 'direct', 'a private address was tunnelled through the proxy')
      assert.equal(seen.length, 0, 'the proxy received a private-address request')
    }
  } finally {
    await dispose()
    proxy.close()
    target.close()
  }
})

test('a policy without ranges leaves the official dispatcher in place', async () => {
  // Returning the official disposer untouched is the documented behaviour; a
  // wrapper here would only add a layer that can disagree with the official one.
  const dispose = await installCidrProxy({ http_proxy: 'http://127.0.0.1:9', no_proxy: '.corp.com' }, { report: () => {} })
  assert.equal(typeof dispose, 'function')
  await dispose()
})
