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
import { MODELS, buildModels, mergeCatalogModels } from './lib/models.mjs'
import { fetchModelOptions } from './lib/catalog.mjs'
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
  parseClaims,
  readDeviceIdentity,
  readStoredToken,
  stateDir,
  writeStoredToken,
} from './lib/credential.mjs'
import { REFRESH_LEAD_MS, expiresAtOfToken, needsRefresh, refreshToken } from './lib/refresh.mjs'
import { findBrowser, hasDisplay, readTokenFromProfile, signInWithBrowser } from './lib/browser.mjs'

const PROVIDER = 'teleagent'
const PLUGIN_ID = 'magpie-teleagent-web-auth'
/** 声明的 appVersion：参与签名，服务端不校验它的具体值，但要与桌面端接近 */
const APP_VERSION = '3.1.1'

/** 账号模型目录缓存时间；失败时保留上一次成功的清单 */
const CATALOG_TTL = 10 * 60_000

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
  /** 每个账号一份模型目录缓存（key 与 guard 一致） */
  const catalogs = new Map()
  /** 每个账号同一时间只续期一次（并发请求同时到期时只花一个请求） */
  const refreshing = new Map()
  function guardFor(key) {
    const existing = guards.get(key)
    if (existing) return existing
    const created = createGuard({ onIdle: () => say('空闲') })
    guards.set(key, created)
    return created
  }

  /**
   * 当前登录态：每次请求现读，重新登录 / 续期后不用重启 magpie。
   *
   * magpie 的 auth 记录可能是 oauth 的 `access`，也可能只是 api 的账号 id
   * （`2124453733313449984` 这种）——后者退回插件自己的 credential.json。
   */
  async function resolveToken(getAuth) {
    let auth = null
    try { auth = await getAuth() } catch { /* 记录暂时读不到 */ }
    let token = preferNewerToken(tokenOf(auth), readStoredToken(PLUGIN_ID))
    if (!token) {
      token = await readTokenFromProfile({ pluginId: PLUGIN_ID, log: (s, m) => say(`${s}: ${m}`) })
      if (token) writeStoredToken(token, PLUGIN_ID)
    }
    return { auth, token }
  }

  /**
   * 临近过期就续期；失败时保留当前仍可用的登录态。
   *
   * 安全约束（借鉴 goodtome 的实测结论）：
   *   - 只在 `exp` 进入 24 小时内（或明确需要强制续期时）才花请求；
   *   - 新 token 必须还是同一个账号、过期时间更晚，否则保留旧的；
   *   - 续期失败（包括终止码）不把仍有效的旧 token 丢掉。
   */
  async function ensureFreshToken({ auth, token }, { force = false } = {}) {
    if (!token) return { auth, token }
    if (!force && !needsRefresh(token)) return { auth, token }

    const key = accountKey(auth, token)
    const running = refreshing.get(key)
    if (running) {
      try { return await running } catch { return { auth, token } }
    }
    const job = refreshAndStore({ auth, token }).catch(() => ({ auth, token }))
    refreshing.set(key, job)
    try {
      return await job
    } finally {
      refreshing.delete(key)
    }
  }

  /** 真正续期一次，并把结果写回本机兜底凭据文件 */
  async function refreshAndStore({ auth, token }) {
    const device = readDeviceIdentity(stateDir(PLUGIN_ID))
    const result = await refreshToken({ token, deviceId: device.deviceId, appVersion: APP_VERSION })
    if (!result.ok) {
      say(`续期未成功：${result.error ?? '未知原因'}${result.terminal ? '（需要重新登录）' : ''}`)
      return { auth, token }
    }

    const before = parseClaims(token) ?? {}
    const check = validate(result.token)
    if (!check.ok) {
      say(`续期返回的登录态不可用（${check.reason}），保留当前登录态`)
      return { auth, token }
    }
    const after = check.claims ?? {}
    // 换账号的响应绝不接受：宁可等旧 token 自然过期
    const beforeId = before.accountId ?? before.userId
    const afterId = after.accountId ?? after.userId
    if (beforeId && afterId && String(beforeId) !== String(afterId)) {
      say('续期返回了另一个账号的登录态，已忽略')
      return { auth, token }
    }
    // 不能把还更晚过期的登录态换成更早过期的
    const beforeExp = typeof before.exp === 'number' ? before.exp * 1000 : 0
    const afterExp = typeof after.exp === 'number' ? after.exp * 1000 : 0
    if (beforeExp && afterExp && afterExp <= beforeExp) {
      say('续期返回的过期时间没有更晚，保留当前登录态')
      return { auth, token }
    }

    writeStoredToken(result.token, PLUGIN_ID)
    say(`登录态已续期${afterExp ? `（至 ${new Date(afterExp).toISOString().slice(0, 10)}）` : ''}`)
    return { auth, token: result.token, refreshed: true }
  }

  /**
   * 拉一次账号模型目录（10 分钟缓存）。失败抛错，由调用方决定退回什么。
   *
   * `provider.models` 和 loader 的未知模型兜底都用它：magpie 不一定先调用
   * `provider.models`，第一次聊天就点名新模型时 loader 也能识别。
   *
   * @param {string} key 账号标识
   * @param {string} token 登录态
   * @returns {Promise<{at:number, models:object, list:object[]}>}
   */
  async function loadCatalog(key, token) {
    const cached = catalogs.get(key)
    if (cached && Date.now() - cached.at < CATALOG_TTL) return cached

    const device = readDeviceIdentity(stateDir(PLUGIN_ID))
    const { models: options } = await fetchModelOptions({
      token,
      installId: device.installId,
      deviceId: device.deviceId,
      appVersion: APP_VERSION,
    })
    const list = mergeCatalogModels(options)
    if (list.length === 0) {
      if (cached) return cached
      throw new Error('模型目录为空')
    }
    const entry = { at: Date.now(), models: buildModels(list), list }
    catalogs.set(key, entry)
    say(`模型目录：${list.map((m) => m.id).join(' / ')}`)
    return entry
  }

  /**
   * 是不是一个真的 token。
   *
   * magpie 对 `type: api` 的账号只存 `key`（这里会变成 `2124453733313449984`
   * 这样的账号 id，不是凭据）。所以不能见到字符串就当 token，否则会把账号 id
   * 当成 token 发到上游。TeleAgent 的 token 一定是 `<tenant>:<JWT>` 或裸 JWT，
   * 带 `.` 且足够长。
   */
  function looksLikeToken(value) {
    return typeof value === 'string' && value.trim().length > 40 && value.includes('.')
  }

  /** 账号记录里取 token：magpie 的 auth 记录，字段名各家插件不统一 */
  function tokenOf(auth) {
    if (!auth) return ''
    const candidates = [
      auth.token, auth.access, auth.key,
      auth.operationToken,
      auth?.metadata?.token, auth?.metadata?.operationToken, auth?.metadata?.access,
    ]
    for (const value of candidates) {
      if (looksLikeToken(value)) return value.trim()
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
      /**
       * 交给 magpie 的续期配置：账号以 oauth 登录时，`expires` 进入 24 小时
       * 内 magpie 会调用下面的 `refresh()`；keepAlive 让后台也按需续期。
       * api 形式的账号不会走这条路，loader 里的 `ensureFreshToken` 兜住。
       */
      refreshLead: REFRESH_LEAD_MS,
      keepAlive: true,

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
        let current = await resolveToken(getAuth)
        if (!current.token) {
          const error = new Error('没有 TeleAgent 登录态：请先执行 magpie plugin login teleagent')
          error.signIn = 'expired'
          throw error
        }

        // 临近过期就先续一次（失败也保留仍有效的旧 token）
        current = await ensureFreshToken(current)

        const check = validate(current.token)
        if (!check.ok) {
          const error = new Error(`TeleAgent 登录态不可用：${check.reason}；请重新执行 magpie plugin login teleagent`)
          error.signIn = 'expired'
          throw error
        }

        const auth = current.auth
        const token = current.token
        const device = readDeviceIdentity(stateDir(PLUGIN_ID))
        const guard = guardFor(accountKey(auth, token))

        return {
          baseURL: TELEAI_BASE_URL,
          // magpie 会按 @ai-sdk/openai-compatible 的规则发
          // `Authorization: Bearer <apiKey>`；签名请求里这个头不是上游凭据，
          // 所以给一个明确但不是凭据的占位值（loader 的 fetch 会删掉它）。
          apiKey: `teleagent:${accountKey(auth, token)}`,
          async fetch(fetchInput, init) {
            // 每次请求现读登录态：重新登录 / 续期 / 换账号都不用重启 magpie。
            let live = await resolveToken(getAuth).catch(() => ({ auth, token }))
            if (!live.token) live = { auth, token }
            live = await ensureFreshToken(live).catch(() => live)
            const tokenNow = live.token

            // 目录外的模型 id 直接 404，**在读凭据之前**就拦下：
            // 上游对未知 id 会静默回落到默认模型（实测：请求 chat-flash，
            // 回的却是另一个厂商的模型）。
            //
            // 允许的 id = 兜底表 + 该账号最近一次 /api/v1/model-options 的目录，
            // 这样新上架的模型（如 xing4.1-preview）不用改代码就能用。
            const key = accountKey(live.auth, tokenNow)
            let catalog = catalogs.get(key)
            const asked = modelOfBody(init?.body)
            // 第一次聊天就点名目录里的新模型时，provider.models 可能还没跑过：
            // 未知 id 先补拉一次目录再判断（失败就按未知处理）。
            if (asked && !catalog && !MODELS.some((m) => m.id.toLowerCase() === asked.toLowerCase())) {
              try {
                catalog = await loadCatalog(key, tokenNow)
              } catch (error) {
                say(`模型目录读取失败：${String(error?.message ?? error).slice(0, 200)}`)
              }
            }
            const known = new Map(MODELS.map((m) => [m.id.toLowerCase(), m.id]))
            for (const model of catalog?.list ?? []) {
              known.set(String(model.id).toLowerCase(), model.id)
            }
            if (asked) {
              const canonical = known.get(asked.toLowerCase())
              if (!canonical) {
                const available = [...known.values()]
                return new Response(JSON.stringify({
                  error: { message: `TeleAgent 没有模型 ${asked}（可用：${available.join(' / ')}）`, type: 'invalid_request_error' },
                }), { status: 404, headers: { 'Content-Type': 'application/json' } })
              }
              // 上游有些模型 id 区分大小写（如 Xing4.1-Preview），目录里怎么写就怎么发
              if (canonical !== asked) {
                try {
                  const parsed = JSON.parse(init.body)
                  parsed.model = canonical
                  init = { ...init, body: JSON.stringify(parsed) }
                } catch { /* 不是 JSON 就原样放行 */ }
              }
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
                token: tokenNow,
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

            // 网关说 token 无效时，续期一次再重试（最多一次）：
            // 既救回「刚好在过期边界」的请求，也不会把失败请求放大成流量。
            if (response.status === 401 && await saysInvalidToken(response)) {
              const renewed = await ensureFreshToken(live, { force: true }).catch(() => live)
              if (renewed.token && renewed.token !== tokenNow) {
                const retry = createSignedFetch({
                  auth: {
                    token: renewed.token,
                    installId: device.installId,
                    deviceId: device.deviceId,
                    appVersion: APP_VERSION,
                  },
                  guard,
                  log: verbose() ? say : undefined,
                })
                response = await retry(fetchInput, init)
              }
            }
            return explainFailure(response)
          },
        }
      },

      /**
       * magpie 自己的续期钩子（账号以 oauth 形式保存时才会被调用）。
       *
       * 按 magpie 的约定返回「覆盖到旧记录上的字段」（`access` / `expires` …），
       * 不是一次登录成功的 `{type:"success"}` 形状——这是 goodtome 的 refresh()
       * 与当前 magpie 不一致的地方，这里按宿主实际契约写。
       */
      async refresh(providerAuth) {
        const token = preferNewerToken(tokenOf(providerAuth), readStoredToken(PLUGIN_ID))
        if (!token) {
          const error = new Error('没有 TeleAgent 登录态，请重新登录')
          error.signIn = 'expired'
          throw error
        }
        // 还没到该续的时候：告诉 magpie「没有可续的」，别白花一次请求
        if (!needsRefresh(token)) return undefined

        const device = readDeviceIdentity(stateDir(PLUGIN_ID))
        const result = await refreshToken({ token, deviceId: device.deviceId, appVersion: APP_VERSION })
        if (!result.ok) {
          const error = new Error(result.error ?? '续期失败')
          if (result.terminal) error.signIn = 'expired'
          throw error
        }

        const before = parseClaims(token) ?? {}
        const check = validate(result.token)
        if (!check.ok) throw new Error(`续期返回的登录态不可用：${check.reason}`)
        const after = check.claims ?? {}
        const beforeId = before.accountId ?? before.userId
        const afterId = after.accountId ?? after.userId
        if (beforeId && afterId && String(beforeId) !== String(afterId)) {
          throw new Error('续期返回了另一个账号的登录态，已拒绝')
        }
        const beforeExp = typeof before.exp === 'number' ? before.exp * 1000 : 0
        const afterExp = typeof after.exp === 'number' ? after.exp * 1000 : 0
        if (beforeExp && afterExp && afterExp <= beforeExp) {
          throw new Error('续期返回的过期时间没有更晚，保留当前登录态')
        }

        writeStoredToken(result.token, PLUGIN_ID)
        return {
          access: result.token,
          refresh: '',
          expires: afterExp || (expiresAtOf(result.token) ?? 0),
        }
      },

      /**
       * 用量（积分余额）。
       *
       * 只反映门户状态：门户与聊天网关是同一个 token，不需要额外凭据。
       * 读不到积分时**保留**模型登录状态——积分问题不该把账号标为过期。
       */
      async usage(getAuth) {
        const { token } = await resolveToken(getAuth)
        if (!token) {
          return {
            signIn: 'kept',
            error: '积分暂不可用：没有 TeleAgent 登录态',
            windows: [],
          }
        }
        const [points, center] = await Promise.all([
          fetchPoints({ token }).catch((e) => ({ ok: false, error: String(e?.message ?? e) })),
          fetchUserCenter({ token }).catch(() => ({ ok: false })),
        ])
        if (!points.ok) {
          return { signIn: 'kept', error: points.error ?? '读取积分失败', windows: [] }
        }
        const windows = [{
          name: '积分余额',
          balance: Number(points.balance ?? 0),
          unit: '积分',
          ...(points.expiresAt ? { runsOutAt: points.expiresAt } : {}),
        }]
        return {
          signIn: 'kept',
          plan: center.ok ? (center.planName ?? undefined) : undefined,
          windows,
        }
      },

      /** 每日签到（幂等；已领返回 done，不重复领取） */
      async checkin(getAuth) {
        const { token } = await resolveToken(getAuth)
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
      /**
       * 每个账号能用的模型，直接问上游 `/api/v1/model-options`。
       *
       * 上游会按账号上下架模型：写死的 `chat-*` 清单会漏掉新模型
       * （如 `{ category: "frontier", model: "xing4.1-preview" }`）。
       * 拉取失败（未登录 / 网络 / 上游改协议）时退回上一次成功的清单，
       * 再退回 `config` 里的兜底表——不能让模型选择器因为一次目录请求而空掉。
       */
      async models(provider, { auth } = {}) {
        const fallback = provider?.models ?? buildModels()
        let token = preferNewerToken(tokenOf(auth), readStoredToken(PLUGIN_ID))
        if (!token) return fallback
        // 账号临近过期时先续一次；失败也继续用旧 token 拉目录
        token = (await ensureFreshToken({ auth, token }).catch(() => ({ token }))).token

        const key = accountKey(auth, token)
        try {
          return (await loadCatalog(key, token)).models
        } catch (error) {
          // 目录问题不该把账号标成过期：保留旧清单/兜底表，聊天照常
          say(`模型目录读取失败：${String(error?.message ?? error).slice(0, 200)}`)
          return catalogs.get(key)?.models ?? fallback
        }
      },
    },

    // -------------------------------------------------------------- 请求头
    /**
     * 让上游看到「同一段对话」的稳定会话头。
     *
     * 上游本来就会按消息 id 归组；补一个由 magpie sessionID 派生的稳定值，
     * 让同一次会话的请求在风控侧也连成一条（借鉴自 goodtome）。
     * 不是 OpenCode 的钩子时宿主会直接忽略，纯增量。
     */
    'chat.headers': async (chatInput, output) => {
      if (chatInput?.model?.providerID !== PROVIDER) return
      if (!output || typeof output.headers !== 'object' || output.headers === null) return
      const sessionId = typeof chatInput?.sessionID === 'string' ? chatInput.sessionID : ''
      if (!sessionId) return
      const stable = sessionId.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 40)
      if (stable) output.headers['x-teleagent-session'] = stable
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

/**
 * 两个来源的登录态挑一个。
 *
 * magpie 的账号记录和插件自己的 credential.json 可能不同步：续期结果只写得进
 * 后者（api 形式的账号没有可写的字段）。同一账号时用过得更晚的那份；账号不同
 * （用户重新登录换了账号）时**永远**以 magpie 的记录为准，避免把旧账号的
 * token 当成当前账号用到别的账号上。
 *
 * @param {string} authToken magpie 账号记录里的 token
 * @param {string} storedToken 本机兜底文件里的 token
 * @returns {string}
 */
function preferNewerToken(authToken, storedToken) {
  if (!authToken) return storedToken || ''
  if (!storedToken) return authToken
  const a = parseClaims(authToken) ?? {}
  const b = parseClaims(storedToken) ?? {}
  const idA = a.accountId ?? a.userId
  const idB = b.accountId ?? b.userId
  if (idA && idB && String(idA) !== String(idB)) return authToken
  const expA = expiresAtOfToken(authToken) ?? 0
  const expB = expiresAtOfToken(storedToken) ?? 0
  return expB > expA ? storedToken : authToken
}

/** 执行签到（幂等：先查状态，已领就不碰领取接口） */
async function claimDaily(auth) {
  return claimDailyPoints(auth)
}

/**
 * 网关的错误体像不像「token 本身无效/过期」。只有这种 401 才值得续期重试；
 * 签名错误（40104）、缺少安全头（40101）续期也没用。
 */
async function saysInvalidToken(response) {
  try {
    const text = await response.clone().text()
    return /40108|invalid token|token\s+(is\s+)?(invalid|expired)|登录态.{0,8}(失效|过期)|令牌.{0,8}(无效|不合法|过期)/i.test(text)
  } catch {
    return false
  }
}

/**
 * 把上游的「看起来成功但其实说不清」的响应翻译成 magpie 能处理的形状。
 *
 * 这些都不是「账号被登出」，所以都报 `kept`（保留登录态）：
 *   - `40101` 缺安全头 / `40103` 时间戳格式 / `40104` 签名不对 / `40105` 疑似攻击
 *     ——插件侧协议问题；`40104/40105` 常是签名或 apiKey 相关，凭据本身是好的；
 *   - `40108 invalid token`——网关不认这份 token。可能是存错了 token 类型
 *     （门户 token 当聊天 token），也可能确实过期；给一条明确的重登提示，
 *     但不在 401 当口把账号抹掉（loader 会按 `exp` 判过期，真的过期照样提示重登）；
 *   - `40109` 封禁 / `40110` 账号停用——封的是模型通道或账号状态，
 *     登录态还在，报 `expired` 会把人往错误方向带；
 *   - `40112`–`40116` 续期终止——必须重登，同样给提示但不在这里抹账号。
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
  const disabled = /40110|account\s+(is\s+)?(disabled|suspended)|账号.{0,6}停用/i.test(text)
  const protocol = /4010[1345]|invalid signature|missing super agent security headers|疑似攻击/i.test(text)
  const invalidToken = /40108|invalid token|token\s+(is\s+)?(invalid|expired)|令牌.{0,8}(无效|不合法|过期)/i.test(text)
  const renewalGone = /4011[2-6]|续期.{0,8}(终止|失效)/i.test(text)
  if (!banned && !disabled && !protocol && !invalidToken && !renewalGone) return response

  // Response 的 headers 是不可变的（fetch 回来的），要加 magpie 自己的头
  // 必须重建一个 Response。正文仍然原样（这里是错误体，很小）。
  const headers = new Headers(response.headers)
  headers.set('x-magpie-sign-in', 'kept')

  let body = status === 204 || status === 205 ? null : text
  if ((invalidToken || renewalGone) && body) {
    try {
      const parsed = JSON.parse(body)
      const hint = invalidToken
        ? '聊天网关不认这份 token（401 invalid token）：可能是存进去的是门户 token，而不是登录聊天用的那份。'
          + '如确认没有过期，执行 `magpie plugin login teleagent` 重新登录一次即可。'
        : '登录态续期已被上游终止（40112–40116）：请执行 `magpie plugin login teleagent` 重新登录。'
      parsed.error = { ...(parsed.error ?? {}), message: hint }
      body = JSON.stringify(parsed)
    } catch { /* 非 JSON：原样返回 */ }
  }

  return new Response(body, { status, statusText: response.statusText, headers })
}

export const _internal = {
  explainFailure,
  saysInvalidToken,
  preferNewerToken,
}

export { buildAuthHeaders, isUpstreamHost, signedPathFrom, TELEAI_LOGIN_PAGE }
