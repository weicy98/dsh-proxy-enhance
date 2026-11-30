# dsh-proxy-enhance

给 DSH 加一个代理设置页。除了能填 `http_proxy`、`no_proxy`，主要是让 CIDR 网段真正生效——DSH 内置的匹配只看域名后缀，`10.0.0.0/8`、`192.168.0.0/16` 写进 `no_proxy` 是不起作用的，这个插件补上这部分。

[English](#english)

## 安装

需要 DSH `>=0.2.2-rc.1 <0.3.0`、Node `>= 22.5`。在 `0.2.3-alpha.3` 上测过。

```sh
dsh plugin --profile web add dsh-proxy-enhance
```

重启 `dsh`，刷新页面，设置里会多出「代理」。

## 怎么用

打开 设置 → 代理，填代理地址和 `no_proxy`。保存后对当前进程立刻生效，不用重启；同时写进 `~/.dsh/.env`，下次启动直接读。

`no_proxy` 用逗号或空格分隔：

| 写法 | 含义 |
|---|---|
| `example.com`、`.example.com`、`*.example.com` | 该主机及其所有子域 |
| `10.0.0.0/8`、`192.168.0.0/16`、`fc00::/7` | 网段 |
| `10.0.0.0/8:8080` | 限定端口的网段 |
| `*` | 全部直连 |

回环地址默认直连，不用写。IPv4、IPv6、`::ffff:` 映射写法都支持。

表单只改你动过的字段。你在 shell 里 export 的代理、或手写进 `.env` 的代理会继续有效，页面会显示出来并标成「尚未由表单接管」；你在页面上改了哪个，往后才由表单管哪个。改 `no_proxy` 不会顺手删掉你手写的 `http_proxy`。

## 注意事项

- **CIDR 只在 DSH 里生效。** `curl`、`git` 这些自己读 `no_proxy` 的程序看不懂网段，还是连内网失败。要让它们也走，得在代理软件那边配局域网规则。
- **shell 里 export 的同名代理，父进程可以按页面走，子进程不行。** 引擎自己的请求用页面的值（设过的字段重启也生效）；但 DSH 派生的 bash 工具、子 agent、MCP 读的是你 export 的原值，这一层由 DSH 的子进程环境决定，插件改不了。想让子进程也用页面配置，就别 export，交给 `.env`（插件已经写好）。`no_proxy` 是例外，子进程也按页面走。
- **代理地址带密码的话，密码会明文写进 `~/.dsh/.env`。** 引擎启动时只从环境变量读代理，重启后要认证，密码只能放在这里。profile 的配置文件里只存去掉密码的地址，那份可以拿去分享。`.env` 的权限插件不动，想只让自己读就 `chmod 600 ~/.dsh/.env`（Windows 上这个权限位不生效，权限由文件 ACL 决定）。
- **只支持 http(s) 代理**，SOCKS 和 PAC 不行，填了保存会被拒。

## 开发

```sh
pnpm install
pnpm test
```

测试重点在 `.env` 的写入（编码必须能被 `node:util` 的 `parseEnv` 原样读回）、按字段接管，以及 CIDR 匹配。Host 部分用真实临时目录跑，断言落在磁盘上。

发版推 `v*` 标签，GitHub Actions 跑测试、核对标签和版本号、打包发到 npm。也能手动触发，默认 dry run。

## 许可

MIT

---

## English

A proxy settings page for DSH. Besides `http_proxy` and `no_proxy`, it makes CIDR ranges work — the built-in matcher only compares hostname suffixes, so `10.0.0.0/8` or `192.168.0.0/16` in `no_proxy` does nothing without this.

Requires DSH `>=0.2.2-rc.1 <0.3.0`, Node `>= 22.5`. Tested on `0.2.3-alpha.3`.

```sh
dsh plugin --profile web add dsh-proxy-enhance
```

Restart `dsh`, refresh, and a **Proxy** section appears in Settings. Saving takes effect on the running process immediately and also writes `~/.dsh/.env` for the next start.

**Limitations:**

- CIDR works only inside DSH. `curl` and `git` read `no_proxy` themselves and cannot parse ranges.
- A proxy you exported in your shell reaches child processes as-is: the engine's own requests follow this page, but bash tools, subagents and MCP servers DSH spawns read the exported value, which the plugin cannot override. Do not export it (let `.env` supply it) if you want children to follow the page too. `no_proxy` is the exception: children follow the page for it.
- A proxy password is written to `~/.dsh/.env` in plaintext; the plugin does not change that file's permissions, so `chmod 600` it yourself if you care (on Windows the mode bits do not apply; permissions follow the file ACL). The profile config keeps only the password-stripped URL.
- Only http(s) proxies. SOCKS and PAC are rejected.