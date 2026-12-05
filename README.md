# magpie-teleagent-web-auth

[![npm](https://img.shields.io/badge/npm-magpie--teleagent--web--auth-blue)](https://www.npmjs.com/package/magpie-teleagent-web-auth)
[![license](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Bring **TeleAgent (天翼 AI 星辰超级智能体)** models into **magpie / OpenCode**.

- Signs in with the **web console's browser session** (`operationToken` cookie) — no API key
- **No TeleAgent desktop app required**, and it never reads the app's credential files
- Includes point balance and daily check-in

[中文文档](README.zh-CN.md)

---

## How it works

After you sign in to the TeleAgent **web console** (<https://agent.teleai.com.cn/teleagent>),
the browser receives an `operationToken` cookie on the `.teleai.com.cn` domain
(646 characters, shaped like `<tenant>:<JWT>`).

Measured: this cookie is **byte-for-byte identical** to the credential decrypted from the
desktop app's `app-auth/token.json` (same SHA-256). So the web session *is* the token the
chat gateway accepts — the desktop app is unnecessary.

Chat requests go to `https://agent.teleai.com.cn/superCowork/sapi/api/v1/chat/completions`
(OpenAI-compatible) and require a **two-step HMAC signature** (see the header comment of
`lib/sign.mjs`). The signature binds an `installId`, but the server only verifies the
**self-consistency** of the signature headers — it does not compare against a registered
installId. Measured: a random-UUID installId/deviceId paired with a real token returns
HTTP 200. So the plugin generates and persists its own device identity
(see `lib/credential.mjs`).

Points and check-in live on a **different service** (`/meter/super-agent/user/portal/*`),
whose authorization only looks at a single `X-Token` header: with/without `userId`,
with/without the Cookie header — all four combinations return code=200.

## Install

```bash
magpie plugin add magpie-teleagent-web-auth
```

Or install straight from a GitHub checkout (magpie accepts folder specs):

```bash
git clone https://github.com/Yamamoto689/magpie-teleagent-web-auth.git
magpie plugin add ./magpie-teleagent-web-auth
```

## Sign in

```bash
magpie plugin login teleagent
```

Two ways:

| Method | When to use | How it works |
|---|---|---|
| **Browser sign-in** | Machines with a GUI (Windows / macOS) | One click opens a **dedicated-profile** browser window. Sign in to TeleAgent there; the plugin reads the session back itself and closes the window. |
| **Paste the session** | No GUI (servers / containers) | Sign in to <https://agent.teleai.com.cn/teleagent> in any browser, then F12 → Application → Cookie → `.teleai.com.cn` → copy the `operationToken` value and paste it. |

Both methods yield exactly the same token.

> **Why not read the browser's cookie database directly**: Chromium-based browsers
> (Edge/Chrome) encrypt cookie values on Windows into `v20` (app-bound encryption, keyed to
> the browser executable), which an external process cannot decrypt. Edge/Chrome 136+ also
> refuse to open a debugging port on the default user data directory. So the plugin goes
> through the browser's own channel (dedicated profile + CDP `Network.getAllCookies`) and
> gets back the plaintext the browser itself decrypted.

## Models

| model id | Name | context | output limit | images |
|---|---|---|---|---|
| `chat-pro` | 智能 (Smart) | 400000 | 65536 | ✅ |
| `chat-flagship` | 旗舰 (Flagship) | 400000 | 65536 | ❌ |
| `chat-flash` | 极速 (Flash) | 400000 | 65536 | ✅ |
| `chat-lite` | 轻量 (Lite) | 100000 | **16384** | ❌ |
| `chat-nano` | 轻速 (Nano) | 100000 | **16384** | ❌ |
| `xing4.1-preview` | 星辰 4.1 Preview (frontier) | 1024000 | 128000 | ❌ |

The list is **dynamic**: after sign-in, `provider.models` asks
`GET /api/v1/model-options` for the models the account can use, and follows
additions/removals. As of 2026-12 the catalog returns the three `chat-*` preset
models plus three `category: "frontier"` models — `xing4.1-preview`,
`qwen4-max` and `kimi-k3.1-pro-a` — and no longer lists `chat-lite` / `chat-nano`.
The table above is the fallback used before sign-in or when that request fails.

Image support for the five built-in models is a measured result (the same image
tried against each model), not an upstream capability declaration. For models
that only exist in the catalog, `capabilities.input.image` is used; if the
catalog omits it, the model is treated as text-only.

## Tools

`magpie-teleagent-web_points` — reports the point balance and daily check-in status.
**Read-only**: it spends no points, triggers no claim, and sends no model requests.

## Account safety (important)

Upstream has risk control, and it **bans the model-call channel** (reporting
`40109 current user is banned`). The account itself still signs in, and points are still
readable. So when an account has been banned, do **not** try to fix it by signing in again.

Accounts have been banned before for **synthetic probing**: 5 models × images tried one by
one, 50–600KB filler bodies, 10/100/265 synthetic tool names, and one real request as a
startup self-check. That is textbook automated probing.

The plugin therefore ships with hard constraints — **do not raise them for performance**
(see `lib/guard.mjs`):

| Mechanism | Value |
|---|---|
| Concurrency limit | 2 |
| Requests per minute | 20 |
| 3 consecutive 401/403 | Circuit break for 10 minutes |
| Startup self-check chat request | **not sent** |

Also **do not**: run `magpie provider test teleagent` in bulk, loop pressure tests, script
your way through the model list, send huge filler bodies, register batches of synthetic
tool names, or repeatedly try signature variants with a real account.

## Session refresh

The session lives about 7 days by default (the JWT `exp`). The plugin renews it through
upstream's `POST /superCowork/sapi/cowork/auth/token-refresh` 24 hours before it is due:

- when magpie stores the account as **oauth**, the `auth.refresh` hook returns the new
  `access` / `expires`;
- when it is stored as **api** (or migrated from an older version), the `loader` re-reads
  the credential before each request, renews when due, and atomically rewrites its own
  credential file;
- a new token is accepted only when it is the **same account** and expires **later**;
  a different account or an earlier expiry is discarded;
- a failed renewal (including terminal codes `40112`–`40116`) never drops a still-valid
  session; sign in again only once it has actually expired.

## Known limitations

- If upstream changes the signature protocol you get `40104 invalid signature` — that means
  the protocol changed, not that the session expired.
- `40108 invalid token` usually means the wrong token kind was stored (a portal token
  instead of the chat token); sign in again when prompted. `40109` (banned) and `40110`
  (disabled) are not sign-outs: the plugin answers `x-magpie-sign-in: kept`.
- Browser sign-in needs Edge / Chrome / Chromium and a display. In containers, use the
  paste-the-session method.

## Self-test

```bash
node test.mjs          # pure-logic unit tests (signature, parsing, efforts, catalog, refresh, errors)
node test.mjs --live   # plus one real chat; needs the TELEAGENT_TOKEN env var
```

The refresh endpoint, the error-code layers, and the rule "points/bans never mark the
account signed out" partly come from
[`goodtome/magpie-teleagent-login`](https://github.com/goodtome/magpie-teleagent-login)
(MIT), rewritten to fit this plugin's dynamic catalog and credential store.

## Protocol notes

The complete two-step HMAC derivation is in the header of `lib/sign.mjs`; the measured
findings about the session and the points API are in the header of `lib/credential.mjs`;
the refresh endpoint and terminal codes are in `lib/refresh.mjs`. Read those three first
when changing the protocol.

## Disclaimer

This is an **unofficial** plugin. It reaches the upstream service by reverse-engineering
its web console protocol, and is provided for learning and personal use only. Please
respect the upstream terms of service — do not use it for bulk scraping, load testing, or
anything else that violates them.

## License

[MIT](LICENSE)
