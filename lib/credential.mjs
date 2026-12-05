/**
 * TeleAgent 凭据：读取「浏览器登录态」。
 *
 * ## 登录态是什么
 *
 * TeleAgent 的网页端（https://agent.teleai.com.cn/teleagent）登录后，
 * 浏览器会在 `.teleai.com.cn` 域下拿到两个 cookie：
 *
 *   operationToken  646 字符，`<tenant>:<JWT>`，**就是聊天网关认的那个 token**
 *   operToken       356 字符，门户用
 *
 * 实测（2026-11-28）：桌面端 `app-auth/token.json` 解密出来的凭据，与网页端
 * `operationToken` cookie **逐字节相同**（SHA-256 一致）。也就是说：
 * 网页登录态 = 桌面端登录态，可以互相替代。
 *
 * ## 为什么只要 X-Token 就能读积分
 *
 * 门户接口（`/meter/super-agent/user/portal/*`）鉴权只看 `X-Token`：
 * 实测带/不带 `userId` 头、带/不带 Cookie 头，四种组合都返回 code=200。
 * 所以插件不需要额外维护 operToken。
 *
 * ## 浏览器 cookie 的加密
 *
 * Chromium 系（Edge/Chrome）在 Windows 上把 cookie 值加密成 `v20`
 * （应用绑定加密，密钥绑在浏览器可执行文件上），外部进程解不开；
 * macOS / Linux 同样是 `v10`（系统钥匙串）。
 *
 * 所以插件**不直接读浏览器的 cookie 库**，而是走浏览器自己的通道：
 * 受控浏览器（插件专用 profile）+ CDP `Network.getAllCookies`，
 * 拿到的值是浏览器自己解密好的明文。见 `lib/browser.mjs`。
 */
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import crypto from 'node:crypto'

/** 网页端登录入口（登录后 cookie 落在 `.teleai.com.cn`） */
export const TELEAI_WEB_ORIGIN = 'https://agent.teleai.com.cn'
export const TELEAI_WEB_APP = TELEAI_WEB_ORIGIN + '/teleagent'
/** 登录页（未登录时会被重定向到这里） */
export const TELEAI_LOGIN_PAGE = TELEAI_WEB_ORIGIN + '/meter/teleagent-login/login'
/** 控制台 cookie 的根域：`teleai.com.cn` */
export const TELEAI_COOKIE_DOMAIN = 'teleai.com.cn'
/** 门户服务根地址（注意：不是聊天网关） */
export const PORTAL_BASE = TELEAI_WEB_ORIGIN + '/meter/super-agent/user/portal'

/** 聊天网关（OpenAI 兼容） */
export const CHAT_BASE = TELEAI_WEB_ORIGIN + '/superCowork/sapi/api/v1'

/**
 * 把天翼 UCloud 的私有 claim 名映射成本模块统一使用的名字。
 *
 * 已登录 token 里出现过两种写法：标准 `accountId` / `userId`，以及带连字符
 * 的 `x-aicloud-account-id` / `x-aicloud-user-id`。后者如果不映射，
 * `inspectToken` 会误报「JWT 里没有账号信息」。原始 claim 全部保留，
 * 只补不删（这段思路借鉴自 goodtome/magpie-teleagent-login 的 canonicalClaims）。
 *
 * @param {object} raw
 * @returns {object}
 */
export function canonicalClaims(raw) {
  const src = raw && typeof raw === 'object' ? raw : {}
  const pick = (...names) => {
    for (const name of names) {
      const value = src[name]
      if (value !== undefined && value !== null && String(value).length > 0) return String(value)
    }
    return undefined
  }
  const accountId = pick(
    'x-aicloud-account-id', 'x-aicloud-user-id',
    'accountId', 'account_id', 'userId', 'user_id', 'uid', 'sub',
  )
  const userId = pick('x-aicloud-user-id', 'x-aicloud-account-id', 'userId', 'user_id', 'uid', 'sub') ?? accountId
  const accountName = pick('accountName', 'name', 'nickName', 'nickname', 'email', 'preferred_username', 'phone')
  const out = { ...src }
  if (accountId !== undefined) out.accountId = accountId
  if (userId !== undefined) out.userId = userId
  if (accountName !== undefined) out.accountName = accountName
  if (out.tenant === undefined) {
    const tenant = pick('tenant', 'tenantId', 'tenant_id')
    if (tenant !== undefined) out.tenant = tenant
  }
  return out
}

/**
 * 解析 JWT 声明（不校验签名，只取内容）。
 * 明文可能带 `<tenant>:` 前缀，取最后一段冒号之后的 JWT。
 *
 * @param {string} token
 * @returns {object|null} 解析失败返回 null
 */
export function parseClaims(token) {
  const raw = String(token ?? '').trim()
  if (!raw) return null
  const jwt = raw.includes(':') ? raw.slice(raw.lastIndexOf(':') + 1) : raw
  const parts = jwt.split('.')
  if (parts.length < 2 || !parts[1]) return null
  try {
    const json = Buffer.from(parts[1], 'base64url').toString('utf8')
    const claims = JSON.parse(json)
    return claims && typeof claims === 'object' ? canonicalClaims(claims) : null
  } catch {
    return null
  }
}

/**
 * 粗略判断 token 是哪一套（仅用于日志/提示，不参与登录判定）。
 *
 * - `sso`：天翼 UPMS 的 uc_auth_token（claim 里带 `tokenType: uc_auth_token_ty`）；
 * - `portal`：门户签的 JWT（有账号声明，没有 tokenType）；
 * - `opaque`：不是 JWT。
 *
 * 注意：**当前能用的登录态是 `portal` 形状**（没有 tokenType），所以绝不能
 * 拿它当拒绝条件；这里只是让 401 invalid token 时的提示更具体。
 */
export function tokenKind(token) {
  const raw = String(token ?? '').trim()
  const payload = raw.slice(raw.lastIndexOf(':') + 1).split('.')[1]
  if (!payload) return 'opaque'
  try {
    const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'))
    if (claims?.tokenType === 'uc_auth_token_ty') return 'sso'
    return 'portal'
  } catch {
    return 'opaque'
  }
}

/**
 * 一个 token 看起来像 TeleAgent 的登录态吗？
 *
 * @param {string} token
 * @returns {{ok: boolean, reason?: string, claims?: object}}
 */
export function inspectToken(token) {
  const raw = String(token ?? '').trim()
  if (!raw) return { ok: false, reason: '凭据为空' }
  const claims = parseClaims(raw)
  if (!claims) return { ok: false, reason: '不是合法的 JWT' }
  const accountId = claims.accountId ?? claims.userId
  if (!accountId) return { ok: false, reason: 'JWT 里没有账号信息', claims }
  const exp = typeof claims.exp === 'number' ? claims.exp * 1000 : undefined
  if (exp !== undefined && exp < Date.now()) {
    return { ok: false, reason: '登录态已过期，请重新登录', claims }
  }
  return { ok: true, claims }
}

/** 凭据里显示用的账号名 */
export function accountNameOf(token) {
  const claims = parseClaims(token)
  const name = claims?.accountName ?? claims?.userName
  const id = claims?.accountId ?? claims?.userId
  if (name) return String(name)
  if (id) return `user_${String(id).slice(-8)}`
  return 'TeleAgent'
}

/** 凭据的过期时间（毫秒时间戳；没有 exp 时返回 undefined） */
export function expiresAtOf(token) {
  const claims = parseClaims(token)
  return typeof claims?.exp === 'number' ? claims.exp * 1000 : undefined
}

/**
 * 设备指纹（installId / deviceId）。
 *
 * ## 为什么可以自己生成
 *
 * 签名把 installId 绑进第 1 步，但服务端**只用签名头的自洽性验签**，
 * 不比对某个已登记的 installId。实测（2026-11-28）：随机 UUID 的
 * installId/deviceId 配真实 token → 聊天网关 HTTP 200。
 *
 * ## 为什么还要持久化
 *
 * 上游按设备标识做风控分组。每次请求换新 ID 会被看成「一个账号有无穷多台
 * 设备」，这正是风控最警惕的形态。所以这里生成一次就固定下来，
 * 存进插件自己的状态目录。
 *
 * @param {string} dir 状态目录
 * @returns {{installId: string, deviceId: string}}
 */
export function readDeviceIdentity(dir) {
  const file = path.join(dir, 'device.json')
  try {
    const saved = JSON.parse(fs.readFileSync(file, 'utf8'))
    if (typeof saved?.installId === 'string' && saved.installId
      && typeof saved?.deviceId === 'string' && saved.deviceId) {
      return { installId: saved.installId, deviceId: saved.deviceId }
    }
  } catch { /* 没有就新建 */ }

  const identity = {
    installId: crypto.randomUUID(),
    // 桌面端的 deviceId 是 12 个字符；这里保持同样的形状
    deviceId: crypto.randomBytes(9).toString('base64url').slice(0, 12),
    createdAt: new Date().toISOString(),
  }
  try {
    fs.mkdirSync(dir, { recursive: true })
    fs.writeFileSync(file, JSON.stringify(identity, null, 2), 'utf8')
  } catch { /* 只读文件系统时退化为本次会话内使用 */ }
  return identity
}

/**
 * 插件的状态目录（放 installId/deviceId 等本机数据）。
 *
 * 优先用 magpie 的配置目录（XDG_CONFIG_HOME 在容器里是 /config），
 * 退回 ~/.config/magpie。
 */
export function stateDir(pluginId = 'magpie-teleagent-web-auth') {
  const base = process.env.XDG_CONFIG_HOME
    ? path.join(process.env.XDG_CONFIG_HOME, 'magpie')
    : path.join(os.homedir(), '.config', 'magpie')
  return path.join(base, pluginId)
}

/**
 * 登录态存哪。
 *
 * 优先 magpie 的 auth 存储（magpie 自己管），插件只读；没有时用状态目录里的
 * 一个文件兜底（例如插件被单独跑测试时）。
 */
export function tokenStorePath(pluginId = 'magpie-teleagent-web-auth') {
  return path.join(stateDir(pluginId), 'credential.json')
}

/** 读本机兜底凭据文件 */
export function readStoredToken(pluginId) {
  try {
    const saved = JSON.parse(fs.readFileSync(tokenStorePath(pluginId), 'utf8'))
    const token = typeof saved?.token === 'string' ? saved.token.trim() : ''
    return token || ''
  } catch {
    return ''
  }
}

/**
 * 写本机兜底凭据文件。
 *
 * 原子写（临时文件 + rename）+ 0600：续期可能在请求中途发生，写一半的 JSON
 * 会让下一次读取直接失败；权限收紧避免同一台机器上的其它用户读到 token。
 */
export function writeStoredToken(token, pluginId) {
  const dir = stateDir(pluginId)
  const file = tokenStorePath(pluginId)
  const tmp = path.join(dir, `.credential.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`)
  try {
    fs.mkdirSync(dir, { recursive: true })
    fs.writeFileSync(tmp, JSON.stringify({
      token,
      updatedAt: new Date().toISOString(),
      expiresAt: expiresAtOf(token) ?? null,
    }, null, 2), { encoding: 'utf8', mode: 0o600 })
    try { fs.chmodSync(tmp, 0o600) } catch { /* Windows 等平台忽略 mode */ }
    fs.renameSync(tmp, file)
    try { fs.chmodSync(file, 0o600) } catch { /* 同上 */ }
    return true
  } catch {
    try { fs.unlinkSync(tmp) } catch { /* 已经不在 */ }
    return false
  }
}

/**
 * 从用户粘贴的内容里取出 operationToken 的值。
 *
 * 允许三种写法：
 *   - `operationToken=<值>`（整串 document.cookie 里的一段）
 *   - `<值>`（裸 token）
 *   - `operationToken=<值>; operToken=<值>`（两段都有，取前一段）
 *
 * 其它 cookie 一律不认：整串 document.cookie 粘错时会存进错误的凭据。
 *
 * @param {string} raw
 * @returns {string} token；认不出返回空串
 */
export function extractOperationToken(raw) {
  const text = String(raw ?? '').trim()
  if (!text) return ''
  const match = /(?:^|;\s*)operationToken=([^;]+)/.exec(text)
  if (match) {
    try { return decodeURIComponent(match[1].trim()) } catch { return match[1].trim() }
  }
  // 裸 token：不含分号、不含 '='
  if (!text.includes(';') && !text.includes('=')) return text
  return ''
}

/**
 * 门户（积分/签到）请求。
 *
 * 只带 `X-Token`（实测够用）。永远不抛错，返回结构化结果。
 *
 * @param {{token:string}} auth
 * @param {string} apiPath 形如 `/points/detail`
 * @param {{query?:Record<string,unknown>, timeoutMs?:number, fetchImpl?:typeof fetch}} [options]
 */
export async function portalRequest(auth, apiPath, {
  query, timeoutMs = 15000, fetchImpl = globalThis.fetch,
} = {}) {
  try {
    const url = new URL(PORTAL_BASE + apiPath)
    if (query) for (const [k, v] of Object.entries(query)) url.searchParams.set(k, String(v))
    const res = await fetchImpl(url.toString(), {
      headers: {
        'X-Token': auth?.token ?? '',
        ...(auth?.userId ? { 'X-User-Id': String(auth.userId) } : {}),
        Accept: 'application/json',
        // 门户页面同源请求：带上 Referer/Origin，尽量贴近浏览器真实请求
        Origin: TELEAI_WEB_ORIGIN,
        Referer: TELEAI_WEB_APP,
        'User-Agent': 'Mozilla/5.0 TeleAgent',
      },
      signal: typeof AbortSignal?.timeout === 'function' ? AbortSignal.timeout(timeoutMs) : undefined,
    })
    const text = typeof res?.text === 'function' ? await res.text() : ''
    let json = null
    try { json = JSON.parse(text) } catch { /* 不是 JSON */ }
    const status = Number(res?.status ?? 0)
    if (res && res.ok === false) {
      const detail = json?.message ?? json?.msg ?? json?.error?.message ?? text.slice(0, 200)
      return { ok: false, status, json, error: `HTTP ${status}${detail ? `：${detail}` : ''}` }
    }
    if (json === null) return { ok: false, status, json, error: '响应不是 JSON（登录态可能已失效）' }
    if (json.code !== undefined && Number(json.code) !== 200) {
      const detail = json?.message ?? json?.msg ?? json?.data?.message ?? ''
      return { ok: false, status, json, error: `${json.code}${detail ? ` ${detail}` : ''}`.trim() }
    }
    return { ok: true, status, json, error: null }
  } catch (error) {
    return { ok: false, status: 0, json: null, error: String(error?.message ?? error).slice(0, 200) }
  }
}

/** 积分余额 */
export async function fetchPoints(auth, options = {}) {
  const r = await portalRequest(auth, '/points/detail', options)
  if (!r.ok) return { ok: false, error: r.error }
  const data = r.json?.data ?? {}
  const groups = Array.isArray(data.groups) ? data.groups : []
  let expiresAt = null
  for (const g of groups) {
    for (const item of g?.active ?? []) {
      const end = item?.effectiveEnd
      if (typeof end === 'string' && (expiresAt === null || end < expiresAt)) expiresAt = end
    }
  }
  return {
    ok: true,
    balance: Number.isFinite(Number(data.pointsBalance)) ? Number(data.pointsBalance) : null,
    userRole: data.userRole ?? null,
    groups,
    expiresAt,
  }
}

/** 每日签到状态（只读） */
export async function fetchDailyStatus(auth, options = {}) {
  const r = await portalRequest(auth, '/companyStore/v2/checkDayTask', options)
  if (!r.ok) return { ok: false, error: r.error }
  const data = r.json?.data ?? {}
  const task = data.daily_task ?? {}
  return {
    ok: true,
    activity: data.activity?.visible === true ? { title: data.activity.activity_title ?? null } : null,
    visible: task.visible === true,
    claimable: Number(task.daily_claimable_points ?? 0),
    claimedToday: task.claimed_today === true,
    totalDays: Number(task.total_claim_days ?? 0),
    totalClaimedPoints: Number(task.total_claimed_points ?? 0),
  }
}

/**
 * 执行每日领取（幂等）。
 *
 * 先查状态：今天已经领过就直接返回，**绝不调用领取接口**；否则调用领取接口，
 * 再查一次确认（避免"接口成功但实际没发"也报成功）。
 *
 * @returns {Promise<{ok:boolean, claimed:boolean, points:number, alreadyClaimed:boolean, error?:string}>}
 */
export async function claimDailyPoints(auth, options = {}) {
  const before = await fetchDailyStatus(auth, options)
  if (!before.ok) return { ok: false, error: before.error }
  if (before.claimedToday) {
    return { ok: true, claimed: false, points: 0, alreadyClaimed: true }
  }

  const r = await portalRequest(auth, '/companyStore/checkTask', {
    ...options,
    query: { type: 'daily_login' },
  })
  if (!r.ok) return { ok: false, error: r.error }

  const after = await fetchDailyStatus(auth, options)
  if (!after.ok) return { ok: false, error: after.error }
  return {
    ok: true,
    claimed: !before.claimedToday && after.claimedToday,
    points: before.claimable,
  }
}

/** 套餐与并发上限 */
export async function fetchUserCenter(auth, options = {}) {
  const r = await portalRequest(auth, '/companyStore/userCenter', options)
  if (!r.ok) return { ok: false, error: r.error }
  const d = r.json?.data ?? {}
  return {
    ok: true,
    planName: d.plan_display_name ?? null,
    balance: d.current_points_balance != null ? Number(d.current_points_balance) : null,
    maxConcurrentTasks: d.max_concurrent_tasks ?? null,
    endDate: d.end_date ?? null,
  }
}
