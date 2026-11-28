/**
 * magpie / OpenCode provider plugin：TeleAgent（天翼 AI 星辰超级智能体）。
 *
 * 与桌面端登录态**无关**：只靠「网页登录态」——浏览器登录后拿到的
 * `operationToken` cookie。实测它与桌面端 `app-auth/token.json` 解密出的
 * 凭据逐字节相同，所以两者可以互相替代，而本插件不需要装桌面端。
 *
 * ## 登录方式（magpie plugin login teleagent）
 *
 * 1. **浏览器登录**：开一个插件专用的浏览器窗口登录 TeleAgent，插件自己把
 *    登录态读回来（专用 profile + CDP，不碰用户日常浏览器的 cookie 库）。
 * 2. **粘贴登录态**：无图形界面（服务器 / 容器）时用这个——在任意浏览器的
 *    TeleAgent 页面登录后，从开发者工具复制 `operationToken` cookie 粘进来。
 *
 * 两种方式拿到的 token 完全等价。
 *
 * ## 请求怎么发
 *
 * 聊天走 `https://agent.teleai.com.cn/superCowork/sapi/api/v1/chat/completions`
 * （OpenAI 兼容），需要两步 HMAC 签名，见 `lib/sign.mjs`。
 * installId / deviceId 由插件自己生成并持久化（见 `lib/credential.mjs`），
 * 不需要桌面端的 device-meta.json。
 *
 * ## 账号安全
 *
 * 上游有风控：合成探测（多模型遍历、超大 body、批量假工具名）曾导致账号被封。
 * 因此并发 2、每分钟 20 次、连续 3 次认证失败熔断 10 分钟，写死在
 * `lib/guard.mjs`，不要为了性能调大。
 */
import {
  TELEAI_BASE_URL,
  buildAuthHeaders,
  createSignedFetch,
  errorBodyOf,
  isUpstreamHost,
  signedPathFrom,
} from './lib/sign.mjs'
import { MODELS, buildModels } from './lib/models.mjs'
import { normalizeUpstreamBody } from './lib/effort.mjs'
import { createGuard } from './lib/guard.mjs'
import {
  TELEAI_LOGIN_PAGE,
  TELEAI_WEB_APP,
  accountNameOf,
  claimDailyPoints,
  expiresAtOf,
  extractOperationToken,
  fetchDailyStatus,
  fetchPoints,
  fetchUserCenter,
  inspectToken,
  readDeviceIdentity,
  readStoredToken,
  stateDir,
  writeStoredToken,
} from './lib/credential.mjs'
import { findBrowser, hasDisplay, readTokenFromProfile, signInWithBrowser } from './lib/browser.mjs'

const PROVIDER = 'teleagent'
const PLUGIN_ID = 'magpie-teleagent-web-auth'
/** 声明的 appVersion：参与签名，服务端不校验它的具体值，但要与桌面端接近 */
const APP_VERSION = '3.1.1'

export default async function TeleAgentWebAuthPlugin(input = {}) {
  const log = (level, message) => {
    try { input?.client?.app?.log?.({ body: { service: PROVIDER, level, message } }) } catch { /* 忽略 */ }
  }
  const verbose = () => {
    const opts = input?.magpie?.options ?? input?.magpie?.option ?? {}
    return opts.verbose === true || opts.debug === true
  }
  const say = (message) => { if (verbose()) log('info', message) }

  /** 每个账号一份 guard（并发/熔断按账号隔离） */
  const guards = new Map()
  function guardFor(key) {
    const existing = guards.get(key)
    if (existing) return existing
    const created = createGuard({ onIdle: () => say('空闲') })
    guards.set(key, created)
    return created
  }

  /** 账号记录里取 token：magpie 的 auth 记录，字段名各家插件不统一 */
  function tokenOf(auth) {
    if (!auth) return ''
    const candidates = [
      auth.token, auth.access, auth.key,
      auth.operationToken,
      auth?.metadata?.token, auth?.metadata?.operationToken, auth?.metadata?.access,
      auth?.metadata?.key,
    ]
    for (const value of candidates) {
      if (typeof value === 'string' && value.trim()) return value.trim()
    }
    return ''
  }

  /** 账号标识（用于 guard 分桶与显示） */
  function accountKey(auth, token) {
    return String(auth?.accountId ?? auth?.uid ?? token?.slice(-16) ?? 'default')
  }

  /** 登录态是不是还有效 */
  function validate(token) {
    return inspectToken(token)
  }

  /** 从请求体里取 model（拿不到返回空串） */
  function modelOfBody(body) {
    if (typeof body !== 'string' || body.length === 0) return ''
    try {
      const parsed = JSON.parse(body)
      return typeof parsed?.model === 'string' ? parsed.model : ''
    } catch {
      return ''
    }
  }

  return {
    // ------------------------------------------------------------ 供应商与模型
    config: async (cfg) => {
      cfg.provider ??= {}
      // 用 ??= ：不覆盖用户在 magpie 里对 teleagent 的配置
      cfg.provider[PROVIDER] ??= {
        name: 'TeleAgent',
        npm: '@ai-sdk/openai-compatible',
        api: TELEAI_BASE_URL,
        models: buildModels(),
      }
      cfg.provider[PROVIDER].options ??= {}
    },

    // ---------------------------------------------------------------- 登录
    auth: {
      provider: PROVIDER,
      icon: 'data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCA2NCA2NCI+PHJlY3Qgd2lkdGg9IjY0IiBoZWlnaHQ9IjY0IiByeD0iMTQiIGZpbGw9IiMwMDVhY2MiLz48cGF0aCBkPSJNSDAlNEEyVjJsMjQgMjBWMjIiIHN0cm9rZT0iI2ZmZiIgc3Ryb2tlLXdpZHRoPSI1IiBzdHJva2UtbGluZWNhcD0iYnJvd3NlciIgc3Ryb2tlLWxpbmVjYXA9IiIgc3Ryb2tlLXdpZHRoPSIjNjQiIHN0cm9rZS1saW5lam9vbj0ibm9uZSIvPjwvc3ZnPg==',
      maxConcurrency: 2,

      methods: [{
        type: 'oauth',
        label: '浏览器登录（TeleAgent 网页登录态）',
        /**
         * 零提示：点一下就开窗，用户在窗口里登录，插件自己把登录态读回来。
         * 与 sensenova / catpaw 的浏览器登录同款——生态惯例是浏览器登录不问问题。
         *
         * `url` 留空：宿主**不要**用用户的日常浏览器打开（那会把登录态写进
         * 用户的浏览器 cookie 库，而我们读不出来——Chromium 的 v20 加密）。
         * 插件自己起一个**专用 profile** 的浏览器窗口。
         */
        authorize() {
          if (!findBrowser()) {
            return {
              type: 'failed',
              error: '本机没有找到 Edge / Chrome / Chromium，无法做浏览器登录；请改用「粘贴登录态」',
            }
          }
          if (!hasDisplay()) {
            return {
              type: 'failed',
              error: '本机没有图形界面，无法弹浏览器窗口；请改用「粘贴登录态」',
            }
          }
          return {
            url: '',
            opened: true,
            instructions:
              '会打开一个专用的浏览器窗口（不是你日常浏览器的数据）。在窗口里完成 TeleAgent 网页登录，插件会自动读取登录态并关闭窗口，无需手动复制任何东西。',
            method: 'auto',
            async callback(_code, { signal } = {}) {
              try {
                const token = await signInWithBrowser({
                  pluginId: PLUGIN_ID,
                  log: (stage, message) => say(`${stage}: ${message}`),
                })
                const check = validate(token)
                if (!check.ok) return { type: 'failed', error: `登录态无效：${check.reason}` }
                writeStoredToken(token, PLUGIN_ID)
                return {
                  type: 'success',
                  refresh: '',
                  access: token,
                  expires: expiresAtOf(token) ?? 0,
                  accountId: accountNameOf(token),
                  uid: String(check.claims?.accountId ?? ''),
                  source: 'browser',
                }
              } catch (e) {
                if (e?.cancelled) return { type: 'failed', error: '登录已取消' }
                return { type: 'failed', error: `TeleAgent 登录失败：${String(e?.message ?? e).slice(0, 300)}` }
              }
            },
          }
        },
      }, {
        type: 'oauth',
        label: '粘贴登录态（无图形界面时用）',
        prompts: [{
          type: 'text',
          key: 'token',
          message: 'operationToken（在 agent.teleai.com.cn 页面登录后，开发者工具 → 应用 → Cookie → .teleai.com.cn → operationToken 的值）',
          validate: (v) => (String(v ?? '').trim() ? undefined : '必填'),
        }],
        /**
         * `oauth` 的 authorize() 要交回 `{url, method, instructions, callback}`，
         * 宿主随后调用 callback() 完成登录；直接返回账号会让宿主一直等一个
         * 不存在的 callback（见猫爪插件里的同一处注释）。
         */
        authorize(inputs) {
          const raw = String(inputs?.token ?? '').trim()
          if (!raw) return { type: 'failed', error: '登录态必填' }
          // 用户可能粘贴整串 document.cookie，也可能只粘 token 本身：
          // 前者取 operationToken 的值；后者必须是一个裸 token。
          const token = extractOperationToken(raw)
          if (!token) return { type: 'failed', error: '没找到 operationToken（形如 operationToken=…）' }
          const check = validate(token)
          if (!check.ok) return { type: 'failed', error: `登录态无效：${check.reason}` }
          writeStoredToken(token, PLUGIN_ID)
          return {
            url: '',
            instructions: '已取到粘贴的登录态，确认即完成登录。',
            method: 'auto',
            callback: async () => ({
              type: 'success',
              refresh: '',
              access: token,
              expires: expiresAtOf(token) ?? 0,
              accountId: accountNameOf(token),
              uid: String(check.claims?.accountId ?? ''),
              source: 'paste',
            }),
          }
        },
      }],

      /**
       * 每个账号的请求：现签 + 现读登录态。
       *
       * 登录态从 magpie 的账号记录里取（登录时存的）；记录里没有就退回本机
       * 兜底文件，再没有就试一次浏览器 profile 的静默读取。
       */
      async loader(getAuth) {
        const auth = await getAuth()
        let token = tokenOf(auth)
        if (!token) token = readStoredToken(PLUGIN_ID)
        if (!token) {
          token = await readTokenFromProfile({ pluginId: PLUGIN_ID, log: (s, m) => say(`${s}: ${m}`) })
          if (token) writeStoredToken(token, PLUGIN_ID)
        }
        if (!token) {
          const error = new Error('没有 TeleAgent 登录态：请先执行 magpie plugin login teleagent')
          error.signIn = 'expired'
          throw error
        }

        const check = validate(token)
        if (!check.ok) {
          const error = new Error(`TeleAgent 登录态不可用：${check.reason}；请重新执行 magpie plugin login teleagent`)
          error.signIn = 'expired'
          throw error
        }

        const device = readDeviceIdentity(stateDir(PLUGIN_ID))
        const guard = guardFor(accountKey(auth, token))

        return {
          baseURL: TELEAI_BASE_URL,
          // magpie 会按 @ai-sdk/openai-compatible 的规则发
          // `Authorization: Bearer <apiKey>`；签名请求里这个头不是上游凭据，
          // 所以给一个明确但不是凭据的占位值（loader 的 fetch 会删掉它）。
          apiKey: `teleagent:${accountKey(auth, token)}`,
          async fetch(fetchInput, init) {
            // 目录外的模型 id 直接 404，**在读凭据之前**就拦下：
            // 上游对未知 id 会静默回落到默认模型（实测：请求 chat-flash，
            // 回的却是另一个厂商的模型）。
            const asked = modelOfBody(init?.body)
            if (asked && !MODELS.some((m) => m.id === asked)) {
              return new Response(JSON.stringify({
                error: { message: `TeleAgent 没有模型 ${asked}（可用：${MODELS.map((m) => m.id).join(' / ')}）`, type: 'invalid_request_error' },
              }), { status: 404, headers: { 'Content-Type': 'application/json' } })
            }

            // 思考档位：上游只认 low / high / max，且不接受"关闭思考"，
            // 在发出去之前削掉（规则见 lib/effort.mjs）。
            const effort = normalizeUpstreamBody(init?.body)
            if (effort.changed) {
              say(`思考档位：${effort.from || '<无>'} → ${effort.to ?? '<删除>'}`)
              init = { ...init, body: effort.body }
            }

            const signed = createSignedFetch({
              auth: {
                token,
                installId: device.installId,
                deviceId: device.deviceId,
                appVersion: APP_VERSION,
              },
              guard,
              log: verbose() ? say : undefined,
            })

            let response
            try {
              response = await signed(fetchInput, init)
            } catch (error) {
              // 熔断/网络问题：交给 magpie 的故障切换
              if (error?.circuitOpen === true) {
                const secs = Math.max(1, Math.ceil((error.retryAfterMs ?? 60_000) / 1000))
                return new Response(JSON.stringify({
                  error: { message: `${error.message}（约 ${Math.ceil(secs / 60)} 分钟后自动恢复）`, type: 'upstream_unavailable' },
                }), { status: 503, headers: { 'Content-Type': 'application/json', 'Retry-After': String(secs) } })
              }
              throw error
            }
            return explainFailure(response)
          },
        }
      },

      /**
       * 用量（积分余额）。
       *
       * 只反映门户状态：门户与聊天网关是同一个 token，不需要额外凭据。
       * 读不到积分时**保留**模型登录状态——积分问题不该把账号标为过期。
       */
      async usage(getAuth) {
        const auth = await getAuth()
        const token = tokenOf(auth) || readStoredToken(PLUGIN_ID)
        if (!token) {
          return {
            signIn: 'kept',
            error: '积分暂不可用：没有 TeleAgent 登录态',
            windows: [],
          }
        }
        const points = await fetchPoints({ token }).catch((e) => ({ ok: false, error: String(e?.message ?? e) }))
        if (!points.ok) {
          return { signIn: 'kept', error: points.error ?? '读取积分失败', windows: [] }
        }
        const windows = [{
          name: '积分余额',
          balance: Number(points.balance ?? 0),
          unit: '积分',
          ...(points.expiresAt ? { runsOutAt: points.expiresAt } : {}),
        }]
        return { signIn: 'kept', windows }
      },

      /** 每日签到（幂等；已领返回 done，不重复领取） */
      async checkin(getAuth) {
        const auth = await getAuth()
        const token = tokenOf(auth) || readStoredToken(PLUGIN_ID)
        if (!token) return { outcome: 'failed', message: '没有 TeleAgent 登录态，请先登录' }
        try {
          const before = await fetchDailyStatus({ token })
          if (!before.ok) return { outcome: 'failed', message: before.error ?? '读取签到状态失败' }
          if (before.claimedToday) return { outcome: 'done', message: '今天已经签过了' }
          if (before.visible === false) return { outcome: 'inactive', message: '当前没有签到活动' }
          const claimed = await claimDaily({ token })
          if (!claimed.ok) return { outcome: 'failed', message: claimed.error ?? '签到失败' }
          if (!claimed.claimed) {
            return { outcome: 'failed', message: '领取接口返回成功，但复查仍显示未签到' }
          }
          return { outcome: 'claimed', credit: Number(claimed.points ?? 0), message: '签到成功' }
        } catch (error) {
          return { outcome: 'failed', message: String(error?.message ?? error) }
        }
      },
    },

    // ---------------------------------------------------- 每个账号的模型清单
    provider: {
      id: PROVIDER,
      async models(provider) {
        const out = {}
        for (const [id, model] of Object.entries(provider.models ?? {})) {
          const known = MODELS.find((m) => m.id === id)
          out[id] = known ? { ...model, rate: known.rate } : model
        }
        return out
      },
    },

    // ---------------------------------------------------------------- 工具
    tool: {
      points: {
        description: '查询当前登录的 TeleAgent 账号积分余额与每日签到状态。只读：不消耗积分、不触发领取、不发任何模型请求。',
        args: { type: 'object', properties: {}, required: [] },
        async execute() {
          const token = readStoredToken(PLUGIN_ID)
          if (!token) return { ok: false, error: '没有 TeleAgent 登录态，请先执行 magpie plugin login teleagent' }
          const [points, daily, center] = await Promise.all([
            fetchPoints({ token }).catch((e) => ({ ok: false, error: String(e?.message ?? e) })),
            fetchDailyStatus({ token }).catch(() => ({ ok: false })),
            fetchUserCenter({ token }).catch(() => ({ ok: false })),
          ])
          if (!points.ok) return { ok: false, error: points.error ?? '读取积分失败' }
          return {
            ok: true,
            balance: points.balance ?? null,
            expiresAt: points.expiresAt ?? null,
            planName: center.ok ? (center.planName ?? null) : null,
            claimedToday: daily.ok ? daily.claimedToday : null,
            claimable: daily.ok ? daily.claimable : null,
            totalClaimDays: daily.ok ? daily.totalDays : null,
            totalClaimedPoints: daily.ok ? daily.totalClaimedPoints : null,
          }
        },
      },
    },
  }
}

// ------------------------------------------------------------------ 辅助

/** 执行签到（幂等：先查状态，已领就不碰领取接口） */
async function claimDaily(auth) {
  return claimDailyPoints(auth)
}

/**
 * 把上游的「看起来成功但其实说不清」的响应翻译成 magpie 能处理的形状。
 *
 * 两个错误都不是登录失效，所以都报 `kept`：
 *   - `40104 invalid signature`：签名协议对不上（上游改了）——凭据是好的；
 *   - `40109 current user is banned`：封的是**模型调用通道**，
 *     登录态仍然有效（积分照样能读），报 `expired` 会把人往错误方向带。
 *
 * 只处理 401/403：其它状态码原样返回（流式响应不能动）。
 * 读错误体用 `clone()`：原响应体保持原样，流式不被破坏。
 */
async function explainFailure(response) {
  const status = Number(response?.status ?? 0)
  if (status !== 401 && status !== 403) return response

  let text = ''
  try {
    text = await response.clone().text()
  } catch {
    return response
  }
  if (!text) return response

  const banned = /40109|is banned|封禁|被封/i.test(text)
  const suspicious = /40104|40105|invalid signature|疑似攻击/i.test(text)
  if (!banned && !suspicious) return response

  // Response 的 headers 是不可变的（fetch 回来的），要加 magpie 自己的头
  // 必须重建一个 Response。正文仍然原样（这里是错误体，很小）。
  const headers = new Headers(response.headers)
  // 两个都不是登录失效：保留登录态，让 magpie 不要把账号标成「需要重新登录」。
  headers.set('x-magpie-sign-in', 'kept')
  const body = status === 204 || status === 205 ? null : text
  return new Response(body, { status, statusText: response.statusText, headers })
}

export { buildAuthHeaders, isUpstreamHost, signedPathFrom, TELEAI_LOGIN_PAGE }
