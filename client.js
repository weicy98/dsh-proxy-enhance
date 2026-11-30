window.__ModuleLoader__.load({
  id: 'dsh-proxy-enhance',
  factory(require) {
    const React = require('react')
    const h = React.createElement
    const NS = 'settings.proxy'
    const NAMESPACE = 'proxy-enhance'
    const EMPTY = { enabled: true, httpProxy: '', httpsProxy: '', allProxy: '', noProxy: '' }
    const PROXY_FIELDS = ['httpProxy', 'httpsProxy', 'allProxy']

    // Copy lives here because `locale/*.json` is read by the Host for display
    // metadata only; nothing ships package JSON to the browser. A settings page
    // that never registers a dictionary renders raw keys, so this table is the
    // registry's content.
    const zh = {
      nav: '代理',
      title: '对外代理',
      description: '作用于引擎的 LLM、联网搜索和 HTTP MCP 请求；保存后重启引擎生效。',
      enabled: '启用代理',
      httpProxy: 'HTTP 代理',
      httpsProxy: 'HTTPS 代理',
      allProxy: '通用代理（所有协议）',
      noProxy: 'no_proxy 白名单',
      noProxyHint: '用逗号或空格分隔；填 * 表示全部直连。本机地址始终直连。',
      cidrHint: '可写 CIDR 网段（如 10.0.0.0/8、192.168.0.0/16）；这类条目只在本插件生效，curl 等外部工具读不懂。',
      urlHint: '仅支持 http:// 和 https:// 代理地址；账号密码会单独保存，不写进配置。',
      managedHint: '这一项由表单接管，保存后写入 .env。',
      inheritedHint: '当前值来自环境变量或 .env，尚未由表单接管；在这里改一次即接管。',
      save: '保存',
      reset: '放弃修改',
      saving: '保存中…',
      saved: '配置已保存。',
      plaintextHint: '账号密码会以明文写入 ~/.dsh/.env。本插件不改该文件权限，需要的话请自行 chmod 600。',
      liveApplied: '当前进程的代理策略已按新配置重新安装。',
      liveFailed: '配置已写入 .env，但当前进程未能重装策略：{error}。',
      restartApplies: '重启引擎后会按 .env 生效。',
      savedAndWritten: '配置已保存，并写入 .env；重启引擎后生效。',
      saveFailed: '保存失败：{error}',
      envFailed: '配置已保存，但写入 .env 失败：{error}',
      envPending: '正在写入 .env…',
      invalidUrl: '代理地址只支持 http:// 和 https://，请检查输入框。',
      loading: '加载中…',
      unavailable: '当前配置里没有可用的代理设置。',
      exportedNotice: '这些代理在 shell 里 export 过，子进程会用 export 的值：{names}。想让子进程也按页面来，取消导出。',
    }
    const en = {
      nav: 'Proxy',
      title: 'Outbound proxy',
      description: 'Applies to engine requests for LLM, web search and HTTP MCP. Restart the engine to apply.',
      enabled: 'Use proxy',
      httpProxy: 'HTTP proxy',
      httpsProxy: 'HTTPS proxy',
      allProxy: 'Proxy for all protocols',
      noProxy: 'no_proxy bypass list',
      noProxyHint: 'Separate entries with commas or spaces. Use * to bypass everything. Loopback is always direct.',
      cidrHint: 'CIDR ranges are supported here (10.0.0.0/8, 192.168.0.0/16); they work through this plugin only — curl and other tools cannot read them.',
      urlHint: 'Only http:// and https:// proxy URLs are supported. Credentials are stored separately.',
      managedHint: 'The form owns this field; saving writes it to .env.',
      inheritedHint: 'This value comes from the environment or .env and is not owned by the form yet. Edit it here to take over.',
      save: 'Save',
      reset: 'Discard changes',
      saving: 'Saving…',
      saved: 'Configuration saved.',
      plaintextHint: 'A username and password are written to ~/.dsh/.env in plaintext. This plugin does not change that file\'s permissions; run chmod 600 on it yourself if you want that.',
      liveApplied: 'This process now uses the new proxy policy.',
      liveFailed: 'Saved to .env, but this process could not reinstall the policy: {error}.',
      restartApplies: 'A restart applies the .env values.',
      savedAndWritten: 'Configuration saved and written to .env; restart the engine to apply.',
      saveFailed: 'Could not save: {error}',
      envFailed: 'Configuration saved, but writing .env failed: {error}',
      envPending: 'Writing .env…',
      invalidUrl: 'Only http:// and https:// proxy URLs are supported. Check the proxy fields.',
      loading: 'Loading…',
      unavailable: 'Proxy settings are unavailable in this profile.',
      exportedNotice: 'These proxies are exported in the shell; child processes use the exported value: {names}. Unset them to make children follow the page.',
    }

    const validUrl = (value) => {
      const text = String(value ?? '').trim()
      if (text === '') return true
      try {
        return ['http:', 'https:'].includes(new URL(text).protocol)
      } catch {
        return false
      }
    }

    // Mirrors env.js splitProxyUrl: string surgery on the authority, so the
    // userinfo is carried verbatim and never re-encoded on the way in.
    const splitUrl = (value) => {
      const text = String(value ?? '').trim()
      if (text === '') return { url: '', userinfo: '' }
      const match = /^([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^/?#]*)([\s\S]*)$/.exec(text)
      if (!match) return { url: text, userinfo: '' }
      const at = match[2].lastIndexOf('@')
      if (at === -1) return { url: text, userinfo: '' }
      return { url: match[1] + match[2].slice(at + 1) + match[3], userinfo: match[2].slice(0, at) }
    }

    return {
      inject: ['slots', 'locale', 'remote', 'remote.settings'],

      apply(ctx) {
        // Without this the page renders `settings.proxy.save` instead of "保存".
        // Disposers ride the plugin's own effect so unload removes the copy.
        ctx.effect(() => ctx.locale.register(NS, { zh, en }), 'dsh-proxy-enhance: dictionaries')
        const t = ctx.locale.bind(NS)

        const label = (text) => h('span', {
          style: { display: 'block', fontSize: 13, color: 'var(--dsw-alias-label-secondary)', marginBottom: 6 },
        }, text)

        const inputStyle = {
          width: '100%', boxSizing: 'border-box', padding: '8px 10px',
          borderRadius: 8, border: '1px solid var(--dsw-alias-border-l1)',
          background: 'var(--dsw-alias-bg-base)', color: 'var(--dsw-alias-label-primary)',
        }

        const ProxySection = () => {
          const [revision, setRevision] = React.useState(undefined)
          const [draft, setDraft] = React.useState(EMPTY)
          const [saved, setSaved] = React.useState(EMPTY)
          // Fields the profile layer really owns. The Host's `user` section is
          // the authority: a field absent there is inherited and the form does
          // not own it yet.
          const [owned, setOwned] = React.useState({})
          const [envSync, setEnvSync] = React.useState('')
          const [error, setError] = React.useState('')
          const [status, setStatus] = React.useState('')
          const [busy, setBusy] = React.useState(false)
          const [ready, setReady] = React.useState(false)

          React.useEffect(() => {
            let alive = true
            const load = async () => {
              try {
                const response = await ctx.remote.settings.describe()
                if (!response.ok) throw new Error(response.error?.message || 'describe failed')
                const view = response.value.namespaces.find((entry) => entry.ns === NAMESPACE)
                if (!view) {
                  if (alive) { setError(t('unavailable')); setReady(true) }
                  return
                }
                if (!alive) return
                const value = view.value || {}
                // `envSync` is Host state, not a form field: it must never round
                // trip through the form's save path.
                const current = { ...EMPTY }
                for (const key of Object.keys(EMPTY)) current[key] = value[key] ?? EMPTY[key]
                const user = view.user || {}
                setOwned(Object.fromEntries(Object.keys(EMPTY).map((key) => [key, Object.hasOwn(user, key)])))
                setEnvSync(typeof value.envSync === 'string' ? value.envSync : '')
                setRevision(view.revision)
                setSaved(current)
                setDraft(current)
                if (alive) setReady(true)
              } catch (cause) {
                if (alive) { setError(String(cause?.message ?? cause)); setReady(true) }
              }
            }
            load()
            const off = typeof ctx.remote.$on === 'function'
              ? ctx.remote.$on('settings/document-updated', (namespace) => {
                if (namespace === NAMESPACE) load()
              })
              : undefined
            return () => { alive = false; off?.() }
          }, [])

          const change = (key) => (value) => {
            setDraft((current) => ({ ...current, [key]: value }))
            setStatus('')
            setError('')
          }

          const save = async () => {
            setBusy(true)
            setStatus('')
            setError('')
            const bad = PROXY_FIELDS.find((key) => !validUrl(draft[key]))
            if (bad) {
              setError(t('invalidUrl'))
              setBusy(false)
              return
            }
            try {
              // Only send the fields the user actually changed: an untouched
              // field must keep whatever the host currently holds, including a
              // value the form inherited.
              const parts = Object.fromEntries(PROXY_FIELDS.map((key) => [key, splitUrl(draft[key])]))
              const ops = []
              if (Boolean(draft.enabled) !== Boolean(saved.enabled)) {
                ops.push({ op: 'set', path: ['enabled'], value: Boolean(draft.enabled) })
              }
              for (const key of PROXY_FIELDS) {
                if (parts[key].url !== saved[key]) ops.push({ op: 'set', path: [key], value: parts[key].url })
              }
              if (String(draft.noProxy ?? '') !== saved.noProxy) {
                ops.push({ op: 'set', path: ['noProxy'], value: String(draft.noProxy ?? '') })
              }

              const response = ops.length === 0
                ? { ok: true, value: undefined }
                : await ctx.remote.settings.mutate(NAMESPACE, ops, revision)
              if (!response.ok) throw new Error(response.error?.message || 'mutate failed')
              if (response.value?.revision !== undefined) setRevision(response.value.revision)

              // The complete URL — userinfo included — is what the form stores:
              // the launcher reads a proxy from the environment at start, so a
              // second credential copy would only add a way for the two to drift.
              const clean = { ...EMPTY }
              clean.enabled = Boolean(draft.enabled)
              for (const field of PROXY_FIELDS) clean[field] = String(draft[field] ?? '').trim()
              clean.noProxy = String(draft.noProxy ?? '')
              const settled = ops.map((op) => op.path[0])
              // Only the fields we just wrote are known to match the profile; the
              // rest keep the values this component loaded.
              const nextSaved = { ...saved }
              for (const field of settled) nextSaved[field] = clean[field]
              setSaved(nextSaved)
              // Keep what the user typed, not the stripped URL the profile holds:
              // replacing the field with a userinfo-free value would erase the
              // credentials from view while `.env` still carried them, so a later edit
              // would silently drop the credentials.
              const nextDraft = { ...nextSaved }
              for (const field of PROXY_FIELDS) {
                if (settled.includes(field)) nextDraft[field] = String(draft[field] ?? '').trim()
              }
              setDraft(nextDraft)
              setStatus(t('saved'))
            } catch (cause) {
              setError(t('saveFailed', { error: String(cause?.message ?? cause) }))
            } finally {
              setBusy(false)
            }
          }

          const reset = () => {
            setDraft({ ...saved })
            setStatus('')
            setError('')
          }

          const field = (key, labelText) => h('label', { style: { display: 'block', marginTop: 14 } },
            label(labelText),
            h('input', {
              type: 'text',
              value: draft[key],
              onChange: (event) => change(key)(event.target.value),
              placeholder: 'http://127.0.0.1:7890',
              style: inputStyle,
            }),
            h('span', {
              style: { display: 'block', fontSize: 12, color: 'var(--dsw-alias-label-tertiary)', marginTop: 4 },
            }, t('urlHint')),
            h('span', {
              style: { display: 'block', fontSize: 12, color: 'var(--dsw-alias-label-tertiary)', marginTop: 2 },
            }, owned[key] ? t('managedHint') : t('inheritedHint')),
          )

          // A URL carrying userinfo will be written to `.env` in plaintext; say so
          // while the field still holds it rather than after a save.
          const hasUserinfo = PROXY_FIELDS.some((key) => /^[a-zA-Z][\w+.-]*:\/\/[^/?#]*@/.test(String(draft[key] ?? '')))
          // Which range entries the list actually carries — the official matcher
          // cannot read these, so the page owns that explanation.
          const cidrEntries = String(draft.noProxy ?? '')
            .split(/[,\s]+/)
            .map((entry) => entry.trim())
            .filter((entry) => /^[0-9a-fA-F:.]+\/\d{1,3}$/.test(entry))

          // Names the launch environment supplies: those win over `.env`, so the
          // page must not imply its own save is what takes effect. The Host
          // reports them on the same channel as the write outcome.
          // `written: exported a,b live-failed: …` — the persisted half and the
          // live-policy half are reported separately, so one cannot hide the other.
          const liveTail = String(envSync).includes(' live-failed: ')
          const liveReason = liveTail ? String(envSync).slice(String(envSync).indexOf(' live-failed: ') + ' live-failed: '.length) : ''
          const head = liveTail ? String(envSync).slice(0, String(envSync).indexOf(' live-failed: ')) : String(envSync)
          const exportedNames = head.startsWith('written: exported ')
            ? head.slice('written: exported '.length).split(',').filter(Boolean)
            : []
          const envWritten = head.startsWith('written')

          const writeNote = () => {
            if (busy) return h('p', { style: { fontSize: 13, color: 'var(--dsw-alias-label-secondary)', marginTop: 12 } }, t('envPending'))
            if (String(envSync).startsWith('failed:')) {
              return h('p', { role: 'alert', style: { fontSize: 13, color: 'var(--dsw-alias-state-error-primary)', marginTop: 12 } },
                t('envFailed', { error: String(envSync).slice('failed:'.length).trim() }))
            }
            if (liveTail) {
              // The file is saved; only this process kept the previous policy.
              return h('div', null,
                h('p', { style: { fontSize: 13, color: 'var(--dsw-alias-state-warn-primary)', marginTop: 12 } },
                  t('liveFailed', { error: liveReason })),
                h('p', { style: { fontSize: 12, color: 'var(--dsw-alias-label-secondary)', marginTop: 2 } }, t('restartApplies')))
            }
            if (envWritten) {
              // Two distinct facts: the file is what a restart reads, and this
              // process already switched policy. A CIDR entry only exists in the
              // latter, so saying both keeps the page honest.
              return h('div', null,
                h('p', { style: { fontSize: 13, color: 'var(--dsw-alias-state-success-primary)', marginTop: 12 } }, t('savedAndWritten')),
                h('p', { style: { fontSize: 12, color: 'var(--dsw-alias-label-secondary)', marginTop: 2 } }, t('liveApplied')))
            }
            return null
          }

          return h('div', {
            style: {
              maxWidth: 640, color: 'var(--dsw-alias-label-primary)',
              background: 'var(--dsw-alias-bg-layer-1)',
              border: '1px solid var(--dsw-alias-border-l1)',
              borderRadius: 12, padding: '18px 20px',
            },
          },
            h('h2', { style: { margin: 0, fontSize: 18 } }, t('title')),
            h('p', {
              style: { margin: '8px 0 0', fontSize: 13, lineHeight: 1.6, color: 'var(--dsw-alias-label-secondary)' },
            }, t('description')),
            !ready ? h('p', { style: { fontSize: 13, marginTop: 16 } }, t('loading')) : null,
            ready ? h('div', null,
              exportedNames.length > 0
                ? h('p', { style: { fontSize: 12, marginTop: 12, color: 'var(--dsw-alias-state-warn-primary)' } },
                    t('exportedNotice', { names: exportedNames.join(', ') }))
                : null,
              h('label', {
                style: { display: 'flex', alignItems: 'center', gap: 8, marginTop: 18, fontSize: 14, cursor: 'pointer' },
              },
                h('input', {
                  type: 'checkbox', checked: Boolean(draft.enabled),
                  onChange: (event) => change('enabled')(event.target.checked),
                  style: { accentColor: 'var(--dsw-alias-state-business-primary)' },
                }),
                h('span', null, t('enabled')),
              ),
              field('httpProxy', t('httpProxy')),
              field('httpsProxy', t('httpsProxy')),
              field('allProxy', t('allProxy')),
              h('label', { style: { display: 'block', marginTop: 14 } },
                label(t('noProxy')),
                h('textarea', {
                  rows: 3,
                  value: draft.noProxy,
                  onChange: (event) => change('noProxy')(event.target.value),
                  placeholder: 'example.com, .internal, localhost',
                  style: { ...inputStyle, resize: 'vertical' },
                }),
                h('span', {
                  style: { display: 'block', fontSize: 12, color: 'var(--dsw-alias-label-tertiary)', marginTop: 4 },
                }, t('noProxyHint')),
                cidrEntries.length > 0
                  ? h('span', {
                      style: { display: 'block', fontSize: 12, marginTop: 4, color: 'var(--dsw-alias-state-business-primary)' },
                    }, t('cidrHint'))
                  : null,
              ),
              hasUserinfo
                ? h('p', { style: { fontSize: 12, marginTop: 12, color: 'var(--dsw-alias-state-warn-primary)' } },
                    t('plaintextHint'))
                : null,
              h('div', { style: { display: 'flex', gap: 10, marginTop: 20 } },
                h('button', {
                  type: 'button',
                  onClick: save,
                  disabled: busy,
                  style: {
                    padding: '8px 16px', borderRadius: 8,
                    border: '1px solid var(--dsw-alias-state-business-primary)',
                    background: 'var(--dsw-alias-state-business-primary)',
                    color: 'var(--dsw-alias-label-primary-foreground)', cursor: 'pointer',
                  },
                }, busy ? t('saving') : t('save')),
                h('button', {
                  type: 'button',
                  onClick: reset,
                  disabled: busy,
                  style: {
                    padding: '8px 16px', borderRadius: 8,
                    border: '1px solid var(--dsw-alias-border-l1)',
                    background: 'transparent', color: 'var(--dsw-alias-label-secondary)', cursor: 'pointer',
                  },
                }, t('reset')),
              ),
              writeNote(),
            ) : null,
            error ? h('p', {
              role: 'alert',
              style: { fontSize: 13, color: 'var(--dsw-alias-state-error-primary)', marginTop: 12 },
            }, error) : null,
            status ? h('p', {
              style: { fontSize: 13, color: 'var(--dsw-alias-state-success-primary)', marginTop: 12 },
            }, status) : null,
          )
        }

        ctx.slots.inject('settings.section', () => ctx.slots.register({
          name: 'settings.section',
          id: 'proxy',
          order: 50,
          label: () => t('nav'),
          locale: NS,
          inject: () => ({ t }),
        }, ProxySection))
      },
    }
  },
})