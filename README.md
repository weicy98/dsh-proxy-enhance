# dsh-proxy-enhance

在 DeepSeek Harness 的「设置」里增加一个**代理**分区：配置引擎对外请求的 HTTP 代理与 `no_proxy` 白名单，并支持官方库读不懂的 **CIDR 网段**。

官方 `@deepseek-ai/dsh-http-proxy` 在启动时从环境解析一份策略，没有界面；它的匹配器只按主机名后缀比对，文档原文写着 CIDR "is not matched"，所以 `10.0.0.0/8` 写进 `no_proxy` 是无效的。本包补上这个界面，以及那些网段。

[English](#english)

## 安装

前置：DSH `>=0.2.2-rc.1 <0.3.0`（不含 0.3.0 及其预发布，即 manifest 里的 `<0.3.0-0`）、Node `>= 22.5`。本插件只用到了这些版本里已稳定存在的 API，实际测试于 `0.2.3-alpha.3`。

```sh
dsh plugin --profile web add dsh-proxy-enhance
```

装完重启 `dsh` 并刷新页面，设置里会出现「代理」。

## 它做什么

- 在「设置 → 代理」里配置 `http_proxy`、`https_proxy`、`all_proxy`、`no_proxy`。
- 写进 `$DSH_HOME/.env`（大小写两套）以便重启后仍然有效，同时对当前进程立即生效，不必重启。
- 作用于引擎自身的出站请求：模型调用、联网搜索、HTTP MCP。终端不受影响，`curl`、`git` 仍用它们继承到的环境。

## 与官方包的关系

不重写代理逻辑。解析、校验、`ALL_PROXY` 如何兜底两个 scheme、HTTPS 如何回退到 HTTP 代理、SOCKS 如何被拒绝、回环如何强制直连，全部来自 `installProxyFromEnvironment`。本包只替换一个判断——某个 URL 是否绕过代理——在后缀匹配旁边加上 CIDR 判断。

CIDR 只能把「走代理」变成「直连」，不会反向，所以两套规则不可能互相矛盾。

## `no_proxy` 写法

逗号或空格分隔。

| 条目 | 含义 |
|---|---|
| `example.com`、`.example.com`、`*.example.com` | 该主机及其所有子域 |
| `10.0.0.0/8`、`192.168.0.0/16`、`fc00::/7` | 网段 |
| `10.0.0.0/8:8080` | 限定端口的网段 |
| `*` | 全部直连 |

回环地址始终直连，无需填写。IPv4、IPv6、`::ffff:` 映射写法与端口限定都支持。

## 表单只管理你改过的字段

你在 shell 里导出的代理、或手写进 `.env` 的代理继续有效。页面会把它显示出来，并标注「尚未由表单接管」。只有你在页面上改过某个字段之后，它才归表单管，此后每次保存都会写入。

编辑一个字段不会动别的字段：改 `no_proxy` 不会顺手删掉手写的 `http_proxy`。关掉开关会移除代理地址，但保留白名单。

## 凭据

代理地址可以带用户名和密码，写成 `http://` + 用户名 + `:` + 密码 + `@` + 代理主机。页面会原样存下，并写进 `~/.dsh/.env`——引擎启动时只从环境变量读代理，重启后还要能认证，密码就必须在那儿。这是明文。

profile 的配置文件里只存去掉密码的地址，那份文件可以安全地分享。

本插件不改动 `.env` 的权限。这个文件是你的，权限由你决定；只有它**新建** `.env` 时才会用 `600`。如果你希望这个文件仅自己可读：

```sh
chmod 600 ~/.dsh/.env
```

## 限制

- **CIDR 只在本插件的实时策略里生效。** `curl`、`git` 等直接读 `no_proxy` 的程序会把网段条目当作无效文本。要让这些工具也走同样的绕过规则，请用代理软件自己的局域网规则。
- **只覆盖引擎流量。** 派生的 shell 或子 agent CLI 继承的是环境变量，不是这个页面。
- **不支持 SOCKS / PAC。** 官方匹配器拒绝它们，所以非 `http(s)` 地址在保存时会被拒绝，而不是被当成「不设代理」。
- **不管理自定义 CA。** 做 TLS 拦截的代理仍需在启动前设置 `NODE_EXTRA_CA_CERTS`。
- **策略本身活不过重启。** `.env` 必须写——那是下次启动唯一会读的地方。
- **没有标题栏或原生外壳界面。** 它就是一个设置分区。

## 开发

```sh
pnpm install
pnpm test
```

测试锁定四类契约：`.env` 编码必须与 `node:util` 的 `parseEnv` 逐字节互逆（含恶意输入）、字段级接管、CIDR 匹配（IPv4/IPv6/映射/端口）、以及 Host 写入路径（符号链接、权限位、如实上报）。Host 部分用真实临时目录驱动 `apply()`，断言落在磁盘上。

发布：推一个 `v*` 标签，GitHub Actions 会跑测试、校验标签与 `package.json` 版本一致、检查打包内容后发到 npm。也可以在 Actions 里手动触发，默认 dry run。

## 许可

MIT

---

## English

Adds a **proxy** section to DeepSeek Harness settings: point the engine's outbound requests at an HTTP proxy, and list what bypasses it — including the **CIDR ranges** the launcher-side matcher cannot read. The shipped `@deepseek-ai/dsh-http-proxy` resolves one policy at launch from the environment and has no UI; its bypass matcher compares hostname suffixes only, and its own documentation says CIDR "is not matched", so `10.0.0.0/8` in `no_proxy` does nothing.

**Install.** Prerequisite: dsh `>=0.2.2-rc.1 <0.3.0` (excluding 0.3.0 and its prereleases, written `<0.3.0-0` in the manifest), Node `>= 22.5`. The plugin uses only APIs that already exist across that range; it is tested against `0.2.3-alpha.3`.

```sh
dsh plugin --profile web add dsh-proxy-enhance
```

Then restart `dsh` and refresh; the section appears as **Proxy**.

**What it does.** Configure `http_proxy`, `https_proxy`, `all_proxy`, and `no_proxy` from Settings → Proxy. They are written to `$DSH_HOME/.env` (both letter cases) so the value survives a restart, and applied to the running process immediately. This covers engine traffic — model requests, web search, HTTP MCP — not a terminal.

**How it relates to the shipped package.** No proxy logic is reimplemented. Resolution, validation, how `ALL_PROXY` covers both schemes, how HTTPS falls back to the HTTP proxy, SOCKS rejection, and the loopback bypass all come from `installProxyFromEnvironment`. This bundle replaces exactly one decision — whether a URL bypasses the proxy — adding a CIDR test beside the suffix test. A CIDR hit can only turn "proxied" into "direct", never the reverse, so the two rule sets cannot contradict each other.

**`no_proxy` syntax.** Separated by commas or spaces: `example.com` / `.example.com` / `*.example.com` cover a host and every subdomain; `10.0.0.0/8`, `192.168.0.0/16`, `fc00::/7` are ranges; `10.0.0.0/8:8080` a port-qualified range; `*` bypasses everything. Loopback is always direct. IPv4, IPv6, `::ffff:` mapped addresses, and port qualifiers are supported.

**Ownership.** A proxy you export, or wrote into `.env` by hand, keeps working; the page shows it and marks it as not managed by the form. A field becomes the form's only once you change it there. Editing one field never touches another.

**Credentials.** A proxy URL may carry a username and a password. The page stores it as typed and writes it to `~/.dsh/.env` — the launcher reads a proxy from the environment at start, so a restart needs the credential there. That file holds it in plaintext. The profile's configuration file keeps only the credentials-stripped URL, so that one stays safe to share. This plugin does not change `.env` permissions: the file is yours. Only a `.env` it creates is written as `600`. To make an existing one owner-only, run `chmod 600 ~/.dsh/.env`.

**Limitations.** CIDR works only inside this plugin's live policy — `curl`, `git`, and anything else reading `no_proxy` directly see a range entry as unparseable text. Engine traffic only; a spawned shell or subagent CLI inherits the environment, not this page. No SOCKS or PAC: a non-`http(s)` address is rejected on save rather than silently treated as "no proxy". No CA management: a TLS-intercepting proxy still needs `NODE_EXTRA_CA_CERTS` before launch. A policy cannot outlive a restart on its own, which is why `.env` is written. It is a settings section and nothing more.

**Development.** `pnpm install && pnpm test`. The suite pins four contracts: `.env` encoding round-trips through `node:util`'s `parseEnv` byte for byte (hostile input included), ownership stays field-scoped, CIDR matching holds for IPv4/IPv6/mapped/port forms, and the Host write path respects symlinks, modes, and honest failure reporting. Releasing: push a `v*` tag; the workflow runs tests, checks the tag against `package.json`, inspects the tarball, and publishes. It can also be started manually, defaulting to a dry run.