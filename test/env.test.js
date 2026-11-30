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
  // Only a real RFC1918 address, or the CIDR test would pick 172.16.0.0/12 for a
  // public or link-local (169.254.x) address and then fail to match it.
  const isPrivate = (address) =>
    address.startsWith('10.') ||
    address.startsWith('192.168.') ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(address)
  for (const list of Object.values(networkInterfaces())) {
    for (const entry of list ?? []) {
      if (entry.family === 'IPv4' && !entry.internal && isPrivate(entry.address)) return entry.address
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

test('a CRLF file keeps its line endings on save', () => {
  // A `.env` written by a Windows editor must not turn into LF on the first
  // save, which would rewrite every line and show up as a whole-file diff.
  const crlf = 'KEEP=1\r\nhttp_proxy=http://corp:3128\r\n'
  const out = rewriteEnv(crlf, { no_proxy: '10.0.0.0/8' })
  assert.ok(out.includes('\r\n'), 'CRLF was not preserved')
  assert.ok(!/[^\r]\n/.test(out), 'a bare LF slipped into a CRLF file')
  assert.deepEqual(readEnv(out), { KEEP: '1', http_proxy: 'http://corp:3128', no_proxy: '10.0.0.0/8' })
  // A new file still uses LF.
  assert.ok(!rewriteEnv('', { http_proxy: 'http://p:1' }).includes('\r\n'))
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
function harness(home, initial = {}, options = {}) {
  const state = { ...empty, ...initial }
  const write = Symbol.for('cosmokit.volatile.write')
  const config = Object.fromEntries(Object.keys(state).map((key) => [key, { get: () => state[key] }]))
  const volatile = { envSync: '' }
  config.envSync = { get: () => volatile.envSync, [write]: (value) => { volatile.envSync = value } }

  // `launch` gives a name a real value (source `process`); `sources` gives one a
  // source only. Both model the launcher's snapshot a plugin reads at start.
  const launchValues = options.launch ?? {}
  const launchSources = options.sources ?? {}
  const launchEnvironmentView = () => ({
    get: (key) => {
      if (launchValues[key] !== undefined) return { value: launchValues[key], source: 'process' }
      if (launchSources[key] !== undefined) return { value: `http://${key.replace(/_/g, '')}.test:80`, source: launchSources[key] }
      return undefined
    },
  })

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
      if (name === 'launchEnvironment') return launchEnvironmentView()
      return undefined
    },
    inject: (names, fn) => {
      if (names.includes('settings')) fn({ effect: (run) => run(), settings: { configure: () => () => {} } })
      if (names.includes('launchEnvironment')) {
        fn({ effect: (run) => run(), launchEnvironment: launchEnvironmentView() })
      }
    },
    effect: (run) => { run(); return () => {} },
    on: (name, fn) => { (handlers[name] ??= []).push(fn); return () => {} },
    provide: (key, value) => { provided[key] = value },
  }

  return {
    apply: () => applyPlugin(ctx, config, options.internals ?? {}),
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

const applyPlugin = (ctx, config, internals) => applyHost(ctx, config, internals)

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

test('an exported no_proxy is not flagged, because children follow the page for it', async () => {
  // proxyEnvironmentForChild hands children the policy's no_proxy, not the
  // export, so a differing exported no_proxy is not a child conflict.
  const home = mkdtempSync(join(tmpdir(), 'proxy-enhance-'))
  const h = harness(home, { noProxy: '10.0.0.0/8' }, { launch: { no_proxy: 'exported.example' } })
  h.apply()
  await settle()
  assert.equal(h.volatile.envSync, 'written')
})

test('an exported proxy with the same value is not flagged as a child conflict', async () => {
  // Same value on both sides means a child sees no difference, so the page has
  // nothing to warn about.
  const home = mkdtempSync(join(tmpdir(), 'proxy-enhance-'))
  const h = harness(home, { httpsProxy: 'http://same:1' }, { launch: { https_proxy: 'http://same:1' } })
  h.apply()
  await settle()
  assert.equal(h.volatile.envSync, 'written', 'a matching export was reported as a conflict')
})

test('an exported proxy the page changed is flagged for child processes', async () => {
  // The engine uses the page value, but a spawned child would use the export, so
  // the page must say so even though the form owns the field.
  const home = mkdtempSync(join(tmpdir(), 'proxy-enhance-'))
  const h = harness(home, { httpsProxy: 'http://page:2' }, { launch: { https_proxy: 'http://exported:1' } })
  h.apply()
  await settle()
  assert.equal(h.volatile.envSync, 'written: exported https_proxy')
})

test('a proxy saved in a previous session applies on the next start', async () => {
  // The launcher alone reads the environment and would ignore the page's `.env`
  // write when the same variable was exported; installing the saved config at
  // start is what makes a saved proxy survive a restart.
  const home = mkdtempSync(join(tmpdir(), 'proxy-enhance-'))
  const installed = []
  const h = harness(home, { httpProxy: 'http://saved:8080' }, {
    internals: { installPolicy: async (env) => { installed.push(env); return async () => {} } },
  })
  h.apply()
  await settle()
  assert.equal(installed.length, 1, 'a saved proxy was not applied on start')
  assert.equal(installed[0].http_proxy, 'http://saved:8080')
})

test('editing one scheme keeps an exported proxy for another', async () => {
  // Building the live policy from the page alone would leave https empty, and the
  // shipped resolver would then send https through the http proxy just entered.
  const home = mkdtempSync(join(tmpdir(), 'proxy-enhance-'))
  const installed = []
  const h = harness(home, {}, {
    launch: { https_proxy: 'http://exported:1111' },
    internals: { installPolicy: async (env) => { installed.push(env); return async () => {} } },
  })
  h.apply()
  await settle()
  installed.length = 0
  await h.edit({ httpProxy: 'http://page:2222' })
  assert.equal(installed.length, 1)
  assert.equal(installed[0].http_proxy, 'http://page:2222')
  assert.equal(installed[0].https_proxy, 'http://exported:1111', 'the exported https proxy was dropped')
})

test('clearing every proxy field while the switch stays on goes direct', async () => {
  // The form owns the field, so an emptied value must mean "no proxy", not
  // "fall back to whatever the launcher read from the environment".
  const home = mkdtempSync(join(tmpdir(), 'proxy-enhance-'))
  const installed = []
  const h = harness(home, {}, {
    internals: { installPolicy: async (env, opts) => { installed.push({ env, direct: opts?.direct === true }); return async () => {} } },
  })
  h.apply()
  await settle()
  await h.edit({ httpProxy: 'http://page:2' })
  assert.equal(installed.at(-1).direct, false)
  await h.edit({ httpProxy: '' })
  assert.equal(installed.at(-1).direct, true, 'clearing the owned field did not go direct')
})

test('editing only no_proxy still installs a live policy', async () => {
  // A bypass list is pointless without a policy to bypass, and the proxy here is
  // supplied by the environment. Skipping the install would silently keep the
  // pre-save policy and never apply the CIDR entry.
  const home = mkdtempSync(join(tmpdir(), 'proxy-enhance-'))
  const installed = []
  const h = harness(home, {}, {
    launch: { https_proxy: 'http://exported:1111' },
    internals: { installPolicy: async (env) => { installed.push(env); return async () => {} } },
  })
  h.apply()
  await settle()
  installed.length = 0
  await h.edit({ noProxy: '10.0.0.0/8' })
  assert.equal(installed.length, 1, 'a no_proxy-only edit did not install a policy')
  assert.equal(installed[0].no_proxy, '10.0.0.0/8')
  assert.equal(installed[0].https_proxy, 'http://exported:1111')
})

test('a save installs the live policy from the values just saved', async () => {
  // Without this the page would persist a file and change nothing until the
  // next restart, which is the whole behaviour this bundle adds.
  const home = mkdtempSync(join(tmpdir(), 'proxy-enhance-'))
  const installed = []
  const h = harness(home, {}, {
    internals: {
      installPolicy: async (env) => {
        installed.push(env)
        return async () => {}
      },
    },
  })
  h.apply()
  await settle()
  assert.equal(installed.length, 0, 'installed a policy before anything was saved')

  await h.edit({ httpProxy: 'http://proxy:8080', noProxy: '10.0.0.0/8' })
  assert.equal(installed.length, 1, 'a save did not install a live policy')
  assert.equal(installed[0].http_proxy, 'http://proxy:8080')
  assert.equal(installed[0].no_proxy, '10.0.0.0/8')
})

test('the off switch does not warn about an exported proxy it has overridden', async () => {
  // While off, children get the direct policy too, so an exported proxy is not a
  // conflict and must not be reported.
  const home = mkdtempSync(join(tmpdir(), 'proxy-enhance-'))
  const h = harness(home, {}, {
    launch: { https_proxy: 'http://exported:1' },
    internals: { installPolicy: async () => async () => {} },
  })
  h.apply()
  await settle()
  await h.edit({ httpProxy: 'http://page:2' })
  await h.edit({ enabled: false })
  assert.equal(h.volatile.envSync, 'written', 'an overridden export was still reported')
})

test('turning the switch off replaces the proxy with a direct policy', async () => {
  // Off must mean direct, not "revert to whatever the launcher read from the
  // environment" — otherwise a shell export keeps proxying after the switch is off.
  const home = mkdtempSync(join(tmpdir(), 'proxy-enhance-'))
  const installed = []
  let disposed = 0
  const h = harness(home, {}, {
    internals: {
      installPolicy: async (env, opts) => {
        installed.push({ env, direct: opts?.direct === true })
        return async () => { disposed += 1 }
      },
    },
  })
  h.apply()
  await settle()
  await h.edit({ httpProxy: 'http://proxy:8080' })
  assert.equal(installed.length, 1)
  assert.equal(installed[0].direct, false)
  await h.edit({ enabled: false })
  assert.equal(installed.length, 2, 'the switch off did not install a direct policy')
  assert.equal(installed[1].direct, true, 'the off state did not ask for a direct policy')
  assert.equal(disposed, 1, 'the previous proxy was left installed')
})

test('a live-policy failure is reported apart from the file write', async () => {
  // The file is already committed when the installer runs, so claiming the save
  // itself failed would misreport what is on disk.
  const home = mkdtempSync(join(tmpdir(), 'proxy-enhance-'))
  const h = harness(home, {}, {
    internals: {
      installPolicy: async () => { throw new Error('dispatcher unavailable') },
    },
  })
  h.apply()
  await settle()
  await h.edit({ httpProxy: 'http://proxy:8080' })
  assert.match(h.volatile.envSync, /^written/, 'the completed write was not reported')
  assert.match(h.volatile.envSync, /live-failed: dispatcher unavailable/)
  // The file really was written: the two facts are independent.
  assert.equal(readFile(home).http_proxy, 'http://proxy:8080')
})

test('a save made during an in-flight save is not dropped', async () => {
  // Two edits landing inside one write must both reach the file; the trailing
  // sync is what makes the last one win.
  const home = mkdtempSync(join(tmpdir(), 'proxy-enhance-'))
  const h = harness(home, {}, {
    internals: {
      installPolicy: async () => {
        await new Promise((resolve) => setTimeout(resolve, 40))
        return async () => {}
      },
    },
  })
  h.apply()
  await settle()
  h.state.httpProxy = 'http://first:8080'
  h.state.noProxy = 'first.internal'
  const first = h.edit({ httpProxy: 'http://first:8080', noProxy: 'first.internal' })
  // Overlap: this lands while the first write is still inside the installer.
  await h.edit({ noProxy: 'second.internal' })
  await first
  await settle()
  const parsed = readFile(home)
  assert.equal(parsed.no_proxy, 'second.internal', 'the later save was lost')
})

test('the page is told when a value comes from the exported environment', async () => {
  // An exported variable outranks `.env`, so a written file is not proof the
  // setting took effect; the page names the variables that win.
  const home = mkdtempSync(join(tmpdir(), 'proxy-enhance-'))
  const h = harness(home, {}, { sources: { https_proxy: 'process', no_proxy: 'user-env' } })
  h.apply()
  await settle()
  await h.edit({ httpProxy: 'http://proxy:8080' })
  assert.equal(h.volatile.envSync, 'written: exported https_proxy')
})

test('a symlinked .env is written through, not replaced', { skip: process.platform === 'win32' ? 'creating a symlink needs a Windows privilege' : false }, async () => {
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

test('the existing file mode is preserved', { skip: process.platform === 'win32' ? 'POSIX mode bits are not meaningful on Windows' : false }, async () => {
  const home = mkdtempSync(join(tmpdir(), 'proxy-enhance-'))
  const file = join(home, '.env')
  writeFileSync(file, 'KEEP=1\n', { mode: 0o640 })
  const h = harness(home)
  h.apply()
  await settle()
  await h.edit({ httpProxy: 'http://proxy:8080' })
  assert.equal(statSync(file).mode & 0o777, 0o640)
})

test('a credential does not change an existing .env mode', { skip: process.platform === 'win32' ? 'POSIX mode bits are not meaningful on Windows' : false }, async () => {
  // The file belongs to the user. A settings page that silently chmods a dotfile
  // is a surprise, not a safety feature, so writing a username and hunter2
  // must leave the mode exactly as it was.
  const home = mkdtempSync(join(tmpdir(), 'proxy-enhance-'))
  const file = join(home, '.env')
  writeFileSync(file, 'KEEP=1\n', { mode: 0o644 })
  const h = harness(home)
  h.apply()
  await settle()
  await h.edit({ httpProxy: 'http://alice:hunter2@proxy:8080' })
  assert.equal(statSync(file).mode & 0o777, 0o644, 'a credentialed write changed the mode')
  assert.match(readFile(home).http_proxy, /alice:hunter2@proxy:8080/)
})

test('a .env this plugin creates is owner-only', { skip: process.platform === 'win32' ? 'POSIX mode bits are not meaningful on Windows' : false }, async () => {
  // With no existing file there is no choice to respect, so a fresh one gets a
  // private default instead of inheriting the process umask.
  const home = mkdtempSync(join(tmpdir(), 'proxy-enhance-'))
  const h = harness(home)
  h.apply()
  await settle()
  await h.edit({ httpProxy: 'http://proxy:8080' })
  assert.equal(statSync(join(home, '.env')).mode & 0o777, 0o600)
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

test('a bypass list with no proxy URL leaves the current policy alone', async () => {
  // Installing here would replace whatever the launcher resolved with a
  // direct-only dispatcher — a silent proxy removal on a settings save.
  const reports = []
  const dispose = await installCidrProxy({ no_proxy: '10.0.0.0/8' }, { report: (m) => reports.push(m) })
  assert.equal(typeof dispose, 'function')
  assert.match(reports.join(' '), /no proxy URL/)
  await dispose()
})

test('a direct policy overrides a proxy the environment installed', async () => {
  // This is what the page's off switch relies on: without a direct install the
  // launcher's env-derived proxy keeps routing.
  const hr = await import('@deepseek-ai/dsh-http-proxy')
  const lookup = (t) => ({ get: (n) => (t[n] === undefined ? undefined : { value: t[n] }) })
  delete process.env.http_proxy
  delete process.env.https_proxy
  process.env.https_proxy = 'http://env-installed:1'
  const outer = await hr.installProxyFromEnvironment(lookup({ https_proxy: 'http://env-installed:1' }), () => {})
  assert.equal(hr.proxyRouteFor(new URL('https://x/')).proxied, true)

  const dispose = await installCidrProxy({}, { direct: true, report: () => {} })
  assert.equal(hr.proxyRouteFor(new URL('https://x/')).proxied, false, 'direct did not override the environment proxy')
  await dispose()
  assert.equal(hr.proxyRouteFor(new URL('https://x/')).proxied, true, 'dispose did not restore the previous policy')
  await outer()
})

test('a policy without ranges still routes by the official rules', async () => {
  // Whether the dispatcher is wrapped is not observable from outside (both are
  // an undici `Agent`), so what this pins is the behaviour that matters: the
  // suffix entry from the official matcher takes effect, and disposal restores
  // the previous dispatcher.
  const { getGlobalDispatcher } = await import('undici')
  const { proxyRouteFor } = await import('@deepseek-ai/dsh-http-proxy')
  const before = getGlobalDispatcher()

  const dispose = await installCidrProxy(
    { http_proxy: 'http://127.0.0.1:9', no_proxy: '.corp.com' },
    { report: () => {} },
  )
  assert.equal(proxyRouteFor(new URL('http://a.corp.com/')).proxied, false, 'suffix entry did not bypass')
  assert.equal(proxyRouteFor(new URL('http://example.com/')).proxied, true, 'unlisted host was not proxied')
  await dispose()
  assert.equal(getGlobalDispatcher(), before, 'disposal did not restore the previous dispatcher')
})
