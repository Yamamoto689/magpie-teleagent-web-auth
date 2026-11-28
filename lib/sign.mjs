/**
 * TeleAgent 上游签名与请求头。
 *
 * ## 两步 HMAC（逆自桌面端 kernel 的 GatewaySigner.Sign）
 *
 * 第 1 步（绑定 installId）：
 *   key = JWT 第三段（token.split(".")[2]）
 *   msg = "superagent-auth-v1/{token}/{installId}/{ts}/{nonce}"
 *   k1  = hex(HMAC-SHA256(key, msg))
 *
 * 第 2 步（请求签名）：
 *   key = k1（作为 64 字符十六进制文本，不是字节）
 *   msg = "superagent-auth-v1\n{METHOD}\n{pathname}\n{ts}\n{nonce}\n{appVersion}\n{sha256hex(body)}"
 *   sig = hex(HMAC-SHA256(key, msg))
 *
 * `pathname` 必须带 `/superCowork/sapi` 前缀（签名用完整路径）。
 *
 * ## 与旧版插件的两处不同（都实测过）
 *
 * 1. **不需要网关 apiKey**。旧插件说少了 `Authorization: Bearer <apiKey>`
 *    会回 40105，那是桌面端 2.7.x 的行为。实测（2026-11-28，桌面端 3.1.1）：
 *    带上完整签名头、**不带** Authorization，聊天网关照样 HTTP 200；
 *    带一个错的 Bearer 也照样 200（网关不校验它）。
 *    所以本插件不读 app.asar、不依赖桌面端安装包。
 *
 * 2. **installId / deviceId 可以自己生成**。签名把 installId 绑进第 1 步，
 *    但服务端只用签名头的自洽性验签，不比对某个已登记的 installId。
 *    实测：随机 UUID 的 installId/deviceId + 真实 token → HTTP 200。
 *    这让插件不再需要桌面端的 device-meta.json。
 *
 * ## 必需的头
 *
 * 少任何一个安全头，上游回 `40101 missing super agent security headers`。
 * 实测这些头**都是必需的**（逐个去掉验证过）：
 *   X-Token / X-App-Version / X-Route-Target / X-Superagent-Device-Id /
 *   X-Superagent-Install-Id / X-Superagent-Timestamp / X-Superagent-Nonce /
 *   X-Superagent-Sign-Version / X-Superagent-Signature
 * 会话与消息 id 由客户端生成（协议里不是服务端下发），本地生成是协议正确的行为。
 */
import crypto from 'node:crypto'

const hex = (buf) => buf.toString('hex')
const sha256hex = (s) => hex(crypto.createHash('sha256').update(s).digest())
const hmacHex = (key, msg) => hex(crypto.createHmac('sha256', key).update(msg).digest())

/** 上游聊天网关（OpenAI 兼容；签名用的 pathname 含 `/superCowork/sapi` 前缀） */
export const TELEAI_ORIGIN = 'https://agent.teleai.com.cn'
export const TELEAI_API_PREFIX = '/superCowork/sapi'
export const TELEAI_CHAT_PATH = '/api/v1/chat/completions'
/** 模型 API 基地址（magpie 拼 `/chat/completions`，所以这里到 `/api/v1` 为止） */
export const TELEAI_BASE_URL = TELEAI_ORIGIN + TELEAI_API_PREFIX + '/api/v1'
/** 签名时使用的完整 pathname */
export const TELEAI_SIGNED_PATH = TELEAI_API_PREFIX + TELEAI_CHAT_PATH
export const TELEAI_ROUTE_TARGET = 'ops-gateway'

/**
 * 纯签名函数（无时间依赖，便于单测）。
 *
 * @param {{token:string, installId:string, appVersion:string, method:string,
 *          pathname:string, ts:string, nonce:string, body:string}} input
 * @returns {{k1:string, signature:string}}
 */
export function computeSignature({ token, installId, appVersion, method, pathname, ts, nonce, body }) {
  const jwtThird = String(token).split('.')[2] ?? ''
  const k1 = hmacHex(jwtThird, `superagent-auth-v1/${token}/${installId}/${ts}/${nonce}`)
  const signature = hmacHex(k1, [
    'superagent-auth-v1', method, pathname, ts, nonce, appVersion, sha256hex(body),
  ].join('\n'))
  return { k1, signature }
}

/** 与桌面端同形的会话/消息标识（协议里由客户端生成） */
function newSessionId() {
  return 'ses_' + crypto.randomBytes(10).toString('hex')
}
function newMessageId() {
  return 'msg_' + crypto.randomBytes(10).toString('hex')
}

/**
 * 单次请求的签名头（每次请求都要新的 ts + nonce）。
 *
 * @param {{token:string, installId?:string, deviceId?:string, appVersion?:string}} auth
 * @param {{body?:string, method?:string, pathname?:string, ts?:string, nonce?:string,
 *          sessionId?:string, messageId?:string, requestId?:string, appVersion?:string,
 *          installId?:string, deviceId?:string}} [options]
 */
export function buildAuthHeaders(auth, {
  body = '',
  method = 'POST',
  pathname = TELEAI_SIGNED_PATH,
  ts: tsIn,
  nonce: nonceIn,
  sessionId,
  messageId,
  requestId,
  appVersion,
  installId,
  deviceId,
} = {}) {
  const ts = tsIn ?? String(Math.floor(Date.now() / 1000))
  const nonce = nonceIn ?? crypto.randomUUID()
  const version = appVersion ?? auth.appVersion ?? '3.1.1'
  const { signature } = computeSignature({
    token: auth.token,
    installId: installId ?? auth.installId ?? '',
    appVersion: version,
    method: method.toUpperCase(),
    pathname,
    ts,
    nonce,
    body: body ?? '',
  })

  // 同一次请求里会话 id 必须一致（root 与 session 指向同一个会话）
  const sid = sessionId ?? newSessionId()
  const mid = messageId ?? newMessageId()

  return {
    'Content-Type': 'application/json',
    Accept: 'application/json',
    'X-Token': auth.token,
    'User-Agent': 'super-agent/1.0',
    'X-App-Version': version,
    'X-Route-Target': TELEAI_ROUTE_TARGET,
    'X-Superagent-Device-Id': deviceId ?? auth.deviceId ?? '',
    'X-Superagent-Install-Id': installId ?? auth.installId ?? '',
    'X-Superagent-Timestamp': ts,
    'X-Superagent-Nonce': nonce,
    'X-Superagent-Sign-Version': 'v1',
    'X-Superagent-Signature': signature,
    'X-Teleai-Run-Unit-Type': 'agent_loop',
    'X-Teleai-Upstream-Request-Id': crypto.randomUUID(),
    'X-Request-Id': requestId ?? crypto.randomUUID(),
    'X-Session-Id': sid,
    'X-Message-Id': mid,
    'X-Teleai-Root-Session-Id': sid,
    'Cache-Control': 'no-cache',
  }
}

/**
 * 从完整 URL 反推签名用的 pathname。
 *
 * magpie 传进来的是「基地址 + 该 API 的路径」，基地址是
 * `https://agent.teleai.com.cn/superCowork/sapi/api/v1`，路径是 `/chat/completions`。
 * 签名要的是 `/superCowork/sapi/api/v1/chat/completions`，也就是 URL 的 pathname。
 */
export function signedPathFrom(url) {
  try {
    const u = new URL(String(url))
    return u.pathname + (u.search || '')
  } catch {
    return TELEAI_SIGNED_PATH
  }
}

/**
 * 请求的地址是不是上游自己。
 *
 * 签名头只能发给 `https://agent.teleai.com.cn`：magpie 的 `api` 是用户可改的
 * 配置，万一被改成别的域名，插件不该把 JWT 签名与设备指纹一起送过去。
 *
 * 比的是 **origin（协议 + 域名 + 端口）**，不是字符串前缀。
 */
export function isUpstreamHost(url) {
  try {
    const u = new URL(String(url))
    const upstream = new URL(TELEAI_ORIGIN)
    return u.protocol === upstream.protocol && u.host === upstream.host
  } catch {
    return false
  }
}

/** 只在错误信息里用的 host，不带 path / query / userinfo。 */
function safeHostOf(url) {
  try {
    return new URL(String(url)).host || '（空域名）'
  } catch {
    return '（无法解析的地址）'
  }
}

/**
 * 造一个「按账号签名」的 fetch，交给 magpie 的 `auth.loader`。
 *
 * @param {object} options
 * @param {{token:string, installId?:string, deviceId?:string, appVersion?:string}} options.auth
 * @param {object} [options.guard] 并发/限速/熔断
 * @param {(event:object)=>void} [options.log]
 * @param {typeof fetch} [options.baseFetch] 测试注入
 */
export function createSignedFetch({ auth, guard, log, baseFetch, onStatus } = {}) {
  const fetchImpl = baseFetch ?? globalThis.fetch
  return async function signedFetch(input, init = {}) {
    const url = typeof input === 'string' ? input : input?.url ?? String(input)
    const method = (init.method ?? 'POST').toUpperCase()
    const body = typeof init.body === 'string' ? init.body : ''
    const pathname = signedPathFrom(url)

    // 签名头只发给上游自己。magpie 的 `api` 是用户可改的配置，指向别处时
    // 不能把 JWT 签名与设备指纹一起送出去：直接拒绝，不发这个请求。
    if (!isUpstreamHost(url)) {
      throw new Error(
        `拒绝向非上游域名发送签名请求：${safeHostOf(url)}`
        + `（只允许 ${new URL(TELEAI_ORIGIN).host}；检查 magpie 里 teleagent 的 api 配置）`,
      )
    }

    const headers = buildAuthHeaders(auth, { body, method, pathname })

    // loader 返回的 headers 与网关请求头合并（后者优先），magpie 已经把
    // sdkHeaders / loader headers / chat.headers 合进 init.headers 了，
    // 这里只需要「我们自己的签名头覆盖」+ 保留其它。
    const incoming = new Headers(init.headers ?? {})
    for (const [k, v] of Object.entries(headers)) {
      if (v === '' || v === undefined) continue
      incoming.set(k, v)
    }
    // magpie 会按 @ai-sdk/openai-compatible 的规则发
    // `Authorization: Bearer <本插件给的占位 key>`，那不是上游凭据，
    // 留着会让上游把它当成一个明显错误的凭据特征，删掉。
    incoming.delete('authorization')

    const run = async () => fetchImpl(url, {
      ...init,
      method,
      headers: incoming,
      body: init.body,
    })

    const res = guard ? await guard.withSlot(run) : await run()
    guard?.observe?.(res.status)
    onStatus?.(res.status)
    log?.({ stage: 'fetch', status: res.status, path: pathname })
    return res
  }
}

/** 上游错误形状：尽量保留厂商原话，便于 agent 直接显示 */
export function errorBodyOf(json, text) {
  const message = json?.error?.message ?? json?.message ?? json?.msg
    ?? (typeof text === 'string' && text.trim() ? text.trim().slice(0, 500) : '')
  return {
    error: {
      message: message || 'TeleAgent 上游返回了错误',
      type: 'upstream_error',
      code: String(json?.code ?? json?.error?.code ?? ''),
    },
  }
}
