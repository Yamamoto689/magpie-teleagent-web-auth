/**
 * 登录态续期：`POST /superCowork/sapi/cowork/auth/token-refresh`。
 *
 * 上游有续期端点（桌面端自己没用它），返回一份新的 `accessToken`。这个能力
 * 借鉴自 `goodtome/magpie-teleagent-login`（MIT）的实测结论：
 *
 * ```text
 * 请求: POST /superCowork/sapi/cowork/auth/token-refresh（空 body、不签名）
 * 响应: data.{ accessToken, expiresIn, absoluteExpiresAt }
 * expiresIn ≈ 604799（7 天），绝对上限约 90 天
 * 40112–40116 / HTTP 401 = 续期被终止，必须重新登录
 * ```
 *
 * 这里只负责「发一次请求、把响应读成结构」，不碰磁盘、不决定什么时候续；
 * 由 `index.mjs` 在登录态临近过期时调用（或由 magpie 的 `auth.refresh` 钩子）。
 */
import crypto from 'node:crypto'

import { TELEAI_API_PREFIX, TELEAI_ORIGIN } from './sign.mjs'

/** 续期接口路径（含 `/superCowork/sapi` 前缀） */
export const TOKEN_REFRESH_PATH = `${TELEAI_API_PREFIX}/cowork/auth/token-refresh`
export const TOKEN_REFRESH_URL = TELEAI_ORIGIN + TOKEN_REFRESH_PATH

/**
 * 提前多久续期。magpie 对 `auth.refreshLead` 的上限就是 24 小时；
 * 续期一次能拿到约 7 天，所以 24 小时前续既不会太勤，也不会在过期后才动手。
 */
export const REFRESH_LEAD_MS = 24 * 60 * 60 * 1000

/**
 * 这些错误码表示「这份登录态彻底不能续了」，只能重新登录。
 * 401 是上游对过期/无效 token 的通用回答；40112–40116 是续期专用终止码。
 */
const TERMINAL_CODES = new Set([401, 40112, 40113, 40114, 40115, 40116])

/**
 * 续期一次。
 *
 * @param {object} input
 * @param {string} input.token 当前登录态
 * @param {string} [input.deviceId] 设备指纹（参与服务端风控分组）
 * @param {string} [input.appVersion] 参与校验的客户端版本
 * @param {number} [input.timeoutMs]
 * @param {typeof fetch} [input.fetchImpl] 测试注入
 * @param {number} [input.nowMs] 测试注入
 * @param {string} [input.nonce] 测试注入
 * @returns {Promise<{ok:boolean, token?:string, expiresIn?:number|null,
 *                    absoluteExpiresAt?:number|null, status?:number, code?:number,
 *                    terminal?:boolean, error?:string}>}
 */
export async function refreshToken({
  token,
  deviceId = '',
  appVersion = '3.1.1',
  timeoutMs = 15_000,
  fetchImpl = globalThis.fetch,
  nowMs = Date.now(),
  nonce = crypto.randomUUID(),
} = {}) {
  if (typeof token !== 'string' || token.trim() === '') {
    return { ok: false, terminal: true, error: '没有 TeleAgent 登录态' }
  }
  if (typeof fetchImpl !== 'function') {
    return { ok: false, error: '当前环境没有可用的 fetch' }
  }

  const ts = String(Math.floor(nowMs / 1000))
  let res
  try {
    res = await fetchImpl(TOKEN_REFRESH_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'X-Token': token,
        'X-Timestamp': ts,
        'X-Nonce': nonce,
        'X-App-Version': appVersion,
        'X-OS-Type': process.platform,
        'X-SuperAgent-Device-Id': deviceId,
        'User-Agent': 'super-agent/1.0',
      },
      body: '',
      signal: typeof AbortSignal?.timeout === 'function' ? AbortSignal.timeout(timeoutMs) : undefined,
    })
  } catch (error) {
    return { ok: false, error: `续期失败：${String(error?.message ?? error).slice(0, 200)}` }
  }

  let text = ''
  try { text = typeof res?.text === 'function' ? await res.text() : '' } catch { /* 下面统一报错 */ }
  let json = null
  try { json = text ? JSON.parse(text) : null } catch { /* 非 JSON */ }

  const status = Number(res?.status ?? 0)
  const code = Number(json?.code ?? json?.error?.code ?? status)
  const detail = json?.message ?? json?.msg ?? json?.error?.message ?? ''

  // 有的网关会 HTTP 200 + code=40112 这种「业务失败」，两种情况都按失败处理。
  const businessFailed = json !== null && json.code !== undefined
    && Number(json.code) !== 0 && Number(json.code) !== 200

  if (!res?.ok || businessFailed) {
    const reason = `${json?.code ?? status}${detail ? ` ${detail}` : ''}`.trim()
    return {
      ok: false,
      status,
      code,
      terminal: TERMINAL_CODES.has(code) || status === 401,
      error: `续期失败：${res?.ok ? '' : `HTTP ${status}`}${reason ? `（${reason}）` : ''}`,
    }
  }

  const data = json?.data ?? json ?? {}
  const access = typeof data.accessToken === 'string' ? data.accessToken
    : (typeof data.token === 'string' ? data.token : '')
  if (!access) {
    return { ok: false, status, code, error: '续期响应里没有 accessToken' }
  }

  return {
    ok: true,
    token: access,
    expiresIn: typeof data.expiresIn === 'number' ? data.expiresIn : null,
    absoluteExpiresAt: parseWhen(data.absoluteExpiresAt),
  }
}

/**
 * 当前登录态是否已到该续期的时候。
 *
 * 没有 `exp` 的 token（例如缺声明的旧凭据）不主动续：宁可继续用能用的，
 * 也不为了「看起来该续」去花一次请求。
 *
 * @param {string} token
 * @param {number} [nowMs]
 * @param {number} [leadMs]
 * @returns {boolean}
 */
export function needsRefresh(token, nowMs = Date.now(), leadMs = REFRESH_LEAD_MS) {
  const exp = expiresAtOfToken(token)
  return typeof exp === 'number' && exp - nowMs <= leadMs
}

/** 从 token 的 `exp` 取毫秒时间戳；取不到返回 undefined */
export function expiresAtOfToken(token) {
  try {
    const raw = String(token ?? '').trim()
    const jwt = raw.includes(':') ? raw.slice(raw.lastIndexOf(':') + 1) : raw
    const payload = jwt.split('.')[1]
    if (!payload) return undefined
    const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'))
    return typeof claims?.exp === 'number' ? claims.exp * 1000 : undefined
  } catch {
    return undefined
  }
}

/** 绝对过期时间可能是毫秒数、秒数或 ISO 字符串；统一成毫秒数 */
function parseWhen(value) {
  if (typeof value === 'number' && Number.isFinite(value) && value > 0) {
    // 10 位是秒，13 位是毫秒
    return value < 1e12 ? value * 1000 : value
  }
  if (typeof value === 'string' && value.trim()) {
    const t = Date.parse(value)
    return Number.isFinite(t) ? t : null
  }
  return null
}
