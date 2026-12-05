# magpie-teleagent-web-auth

[![npm](https://img.shields.io/badge/npm-magpie--teleagent--web--auth-blue)](https://www.npmjs.com/package/magpie-teleagent-web-auth)
[![license](https://img.shields.io/badge/license-MIT-green)](LICENSE)

把 **TeleAgent（天翼 AI 星辰超级智能体）** 的模型接进 **magpie / OpenCode**。

- 登录靠**网页端的浏览器登录态**（`operationToken` cookie），不需要 API Key
- **不需要装 TeleAgent 桌面端**，也不读它的凭据文件
- 带积分余额与每日签到

[English](README.md)

---

## 一、它是怎么工作的

TeleAgent 的**网页端**（<https://agent.teleai.com.cn/teleagent>）登录后，浏览器会在
`.teleai.com.cn` 域下拿到一个 `operationToken` cookie（646 字符，形如 `<tenant>:<JWT>`）。

实测（2026-11-28）：这个 cookie **与桌面端 `app-auth/token.json` 解密出来的凭据逐字节相同**
（SHA-256 一致）。所以网页登录态就是聊天网关认的那个 token——不需要桌面端。

聊天请求走 `https://agent.teleai.com.cn/superCowork/sapi/api/v1/chat/completions`
（OpenAI 兼容），需要**两步 HMAC 签名**（见 `lib/sign.mjs` 顶部注释）。
签名要绑定 `installId`，但服务端**只用签名头的自洽性验签**，不比对某个已登记的
installId——实测随机 UUID 的 installId/deviceId 配真实 token 直接 HTTP 200。
所以插件自己生成并持久化一对设备指纹即可（`lib/credential.mjs`）。

积分/签到是**另一个服务**（`/meter/super-agent/user/portal/*`），鉴权只看 `X-Token`
一个头：带/不带 `userId`、带/不带 Cookie，四种组合实测都返回 200。

## 二、安装

```bash
magpie plugin add magpie-teleagent-web-auth
```

也可以直接用 GitHub 源码目录装（magpie 支持 folder spec）：

```bash
git clone https://github.com/Yamamoto689/magpie-teleagent-web-auth.git
magpie plugin add ./magpie-teleagent-web-auth
```

## 三、登录

```bash
magpie plugin login teleagent
```

两个方式：

| 方式 | 什么时候用 | 怎么做 |
|---|---|---|
| **浏览器登录** | 有图形界面的机器（Windows / macOS） | 点一下，插件开一个**专用 profile** 的浏览器窗口，在窗口里登录 TeleAgent，插件自己把登录态读回来并关窗 |
| **粘贴登录态** | 无图形界面（服务器 / 容器） | 在任意电脑的浏览器登录 <https://agent.teleai.com.cn/teleagent>，F12 → 应用 → Cookie → `.teleai.com.cn` → 复制 `operationToken` 的值，粘进来 |

两种方式拿到的 token 完全等价。

> **为什么不直接读浏览器的 cookie 库**：Chromium 系（Edge/Chrome）在 Windows 上把 cookie
> 值加密成 `v20`（应用绑定加密，密钥绑在浏览器可执行文件上），外部进程解不开；
> Edge/Chrome 136+ 还拒绝在默认用户数据目录上开调试端口。所以插件走浏览器自己的
> 通道（专用 profile + CDP `Network.getAllCookies`），拿到的是浏览器自己解密好的明文。

## 四、模型

| model id | 名称 | context | 输出上限 | 图片 |
|---|---|---|---|---|
| `chat-pro` | 智能 | 400000 | 65536 | ✅ |
| `chat-flagship` | 旗舰 | 400000 | 65536 | ❌ |
| `chat-flash` | 极速 | 400000 | 65536 | ✅ |
| `chat-lite` | 轻量 | 100000 | **16384** | ❌ |
| `chat-nano` | 轻速 | 100000 | **16384** | ❌ |
| `xing4.1-preview` | 星辰 4.1 Preview（frontier） | 1024000 | 128000 | ❌ |

模型清单是**动态**的：登录后 `provider.models` 会请求
`GET /api/v1/model-options`，跟随账号上下架。2026-12 的目录返回 3 个 `chat-*`
预置模型 + 3 个 `category: "frontier"`（`xing4.1-preview` / `qwen4-max` /
`kimi-k3.1-pro-a`），已经**不再包含** `chat-lite` / `chat-nano`。
上表是未登录或目录请求失败时的兜底。

图片能力：五个内置模型按实测结论（同一张图片逐个试），不信上游目录；
只存在于目录里的新模型才参考 `capabilities.input.image`，目录没给就按纯文本处理。

## 五、工具

`magpie-teleagent-web_points`：查积分余额与每日签到状态。**只读**——不消耗积分、不触发领取、
不发任何模型请求。

## 六、账号安全（重要）

上游有风控，**封的是模型调用通道**（报 `40109 current user is banned`），账号本身还能登录、
积分还能查。所以账号曾经被封时，不要用「重新登录」去试。

历史上因为**合成探测**被封过：5 个模型 × 图片逐个试、50–600KB 填充体、10/100/265 个
合成工具名、每次启动发一次真实请求自检。这些是教科书式自动化探测。

因此本插件内置了硬约束，**不要为了性能调大**（见 `lib/guard.mjs`）：

| 机制 | 值 |
|---|---|
| 并发上限 | 2 |
| 每分钟上限 | 20 |
| 连续 3 次 401/403 | 熔断 10 分钟 |
| 启动自检聊天请求 | **不发** |

另外这些**不要做**：批量跑 `magpie provider test teleagent`、循环压测、脚本遍历模型、
发超大填充体、批量注册合成工具名、用真实账号反复试签名变体。

## 七、登录态续期

登录态默认约 7 天（JWT 的 `exp`）。插件会在到期前 24 小时调用上游的
`POST /superCowork/sapi/cowork/auth/token-refresh` 自动续期：

- magpie 以 **oauth** 形式保存账号时，走 `auth.refresh` 钩子（返回新的
  `access` / `expires`）；
- 以 **api** 形式保存（或从旧版本迁移过来）时，`loader` 在每次请求前现读、
  需要时续期，并原子写回本机凭据文件；
- 只接受「同一账号、过期时间更晚」的新 token；换账号或过期更早的响应直接丢弃；
- 续期失败（包括终止码 `40112`–`40116`）**不会**丢掉当前仍可用的登录态，
  真正过期后再登录一次即可。

## 八、已知限制

- 上游改了签名协议会回 `40104 invalid signature`——这是协议变了，不是登录失效。
- `40108 invalid token` 多半是存错了 token 类型（门户 token 当聊天 token），
  按提示重新登录一次即可；`40109` 封禁 / `40110` 停用也不是「被登出」，
  插件会把登录态标成保留（`x-magpie-sign-in: kept`）。
- 浏览器登录需要 Edge / Chrome / Chromium 和图形界面；容器里请用粘贴登录态。

## 九、自检

```bash
node test.mjs          # 纯逻辑单测（签名、解析、档位、模型目录、续期、错误翻译）
node test.mjs --live   # 再加一次真实聊天，需要 TELEAGENT_TOKEN 环境变量
```

## 十、协议笔记

`lib/sign.mjs` 顶部有完整的两步 HMAC 推导，`lib/credential.mjs` 顶部有登录态与
积分接口的实测结论，`lib/refresh.mjs` 顶部是续期端点与终止码。改协议时先看这三处。

续期端点、错误码分层与「不因积分/封禁把账号标成过期」的处置方式，部分结论来自
[`goodtome/magpie-teleagent-login`](https://github.com/goodtome/magpie-teleagent-login)
（MIT），已按本插件的动态模型目录与凭据存储方式重写。

## 免责声明

这是一个**非官方**插件，通过逆向理解上游的网页端协议来接入，仅供学习与个人使用。
请遵守上游服务的条款，不要用它做批量抓取、压测或任何违反服务条款的行为。

## License

[MIT](LICENSE)
