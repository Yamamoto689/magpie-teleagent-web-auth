/**
 * 账号级模型目录：`GET /superCowork/sapi/api/v1/model-options`。
 *
 * 上游只在这里公布当前账号**能用的模型**（账号上下架会变），所以插件不能只靠
 * 写死的 `chat-*` 清单：例如 2026-12 目录里多出来的
 * `{ category: "frontier", model: "xing4.1-preview" }`，写死清单里没有，
 * loader 会直接 404，模型在 magpie 里就永远用不了。
 *
 * ## 响应形状（实测，字段比桌面端多）
 *
 * ```json
 * { "code": 200, "data": { "version": "...", "models": [
 *   { "model": "chat-pro", "display_name": "智能", "is_default": true,
 *     "points_multiplier": "x0.6", "context_limit": null, "description": "..." },
 *   { "category": "frontier", "model": "xing4.1-preview", "display_name": "星辰 4.1" }
 * ] } }
 * ```
 *
 * 字段在不同版本里出现过 `model` / `id`、`display_name` / `name`、
 * `points_multiplier` / `rate`、`context_limit` / `context_window`，
 * 这里全部兼容；没给的字段交给 `lib/models.mjs` 的兜底表补。
 *
 * ## 鉴权
 *
 * 业务接口不走聊天签名，但要两套头一起发：`X-SuperAgent-*` 和
 * 渲染进程的 `X-Timestamp` / `X-Nonce` / `X-OS-Type`。少一个回
 * `40101 missing super agent security headers`（与 `baijiu666/magpie-TeleAgent`
 * 的实测结论一致）。
 */
import crypto from 'node:crypto'

import { TELEAI_API_PREFIX, TELEAI_ORIGIN, TELEAI_ROUTE_TARGET } from './sign.mjs'

/** 目录接口的完整路径（含 `/superCowork/sapi` 前缀） */
export const MODEL_OPTIONS_PATH = `${TELEAI_API_PREFIX}/api/v1/model-options`
export const MODEL_OPTIONS_URL = `${TELEAI_ORIGIN}${MODEL_OPTIONS_PATH}`

/**
 * 业务接口请求头。
 *
 * @param {{token:string, installId?:string, deviceId?:string, appVersion?:string,
 *          nowMs?:number, nonce?:string}} input
 */
export function buildCatalogHeaders({
  token,
  installId = '',
  deviceId = '',
  appVersion = '3.1.1',
  nowMs = Date.now(),
  nonce = crypto.randomUUID(),
}) {
  const ts = String(Math.floor(nowMs / 1000))
  return {
    'X-Token': token,
    'X-App-Version': appVersion,
    'X-Route-Target': TELEAI_ROUTE_TARGET,
    'X-SuperAgent-Device-Id': deviceId,
    'X-SuperAgent-Install-Id': installId,
    'X-SuperAgent-Timestamp': ts,
    'X-SuperAgent-Nonce': nonce,
    // 桌面端渲染进程那套业务头（model-options 必需）
    'X-Timestamp': ts,
    'X-Nonce': nonce,
    'X-OS-Type': process.platform,
    'X-Channel-Id': '',
    'X-Runtime-Env': '',
    Accept: 'application/json',
    'User-Agent': 'super-agent/1.0',
  }
}

/** 从任意版本的响应里取出 models 数组 */
export function modelsOfResponse(json) {
  if (Array.isArray(json)) return json
  const data = json?.data ?? json
  if (Array.isArray(data)) return data
  if (Array.isArray(data?.models)) return data.models
  if (Array.isArray(json?.models)) return json.models
  return []
}

/** 上游给的点数倍率 → magpie 认的 `x0.6` 写法；没有就返回空串 */
export function formatRate(value) {
  if (typeof value === 'number') {
    return Number.isFinite(value) && value > 0 ? `x${value}` : ''
  }
  if (typeof value !== 'string') return ''
  const text = value.trim()
  if (!text) return ''
  if (/^x/i.test(text)) return `x${text.slice(1)}`
  const n = Number(text)
  return Number.isFinite(n) && n > 0 ? `x${text}` : ''
}

/** 转成正整数，拿不到就返回 undefined */
function positive(value) {
  const n = Number(value)
  return Number.isFinite(n) && n > 0 ? n : undefined
}

/**
 * 上下文/输出上限在目录里有两种形状（都实测见过）：
 *
 *   "context_limit": null
 *   "context_limit": { "input": 896000, "output": 128000, "context": 1024000 }
 *
 * 后者是 `xing4.1-preview` 的写法：`context` 是总窗口，`input` 是可用输入，
 * `output` 是最大输出。magpie 的 `limit.context` 表示总窗口，所以取
 * `context ?? input`。
 */
function limitsOf(raw) {
  const limit = raw.context_limit ?? raw.context_window ?? raw.contextWindow ?? raw.context
  let contextWindow
  let maxTokens
  if (limit && typeof limit === 'object' && !Array.isArray(limit)) {
    contextWindow = positive(limit.context ?? limit.input)
    maxTokens = positive(limit.output ?? limit.max_output_tokens)
  } else {
    contextWindow = positive(limit)
  }
  maxTokens ??= positive(
    raw.max_output_tokens ?? raw.max_tokens ?? raw.maxTokens ?? raw.output ?? raw.output_limit,
  )
  return { contextWindow, maxTokens }
}

/**
 * 目录里的能力声明。注意它**不完全可信**：实测 chat-pro / chat-flash 能看图，
 * 目录却把它们的 `image` 标成 false。所以已知模型以 `lib/models.mjs` 的实测
 * 表为准；只有目录里新出现的模型才参考这里。
 */
function visionOf(raw) {
  const image = raw.capabilities?.input?.image ?? raw.capabilities?.image
  return typeof image === 'boolean' ? image : undefined
}

/**
 * 把一条上游模型选项转成插件的模型描述（未给的值保持 undefined，稍后兜底）。
 *
 * @returns {{id:string, name?:string, contextWindow?:number, maxTokens?:number,
 *            rate?:string, category?:string, description?:string,
 *            vision?:boolean, isDefault?:boolean}|null}
 */
export function normalizeModelOption(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const id = String(raw.model ?? raw.id ?? '').trim()
  if (!id) return null

  const name = String(raw.display_name ?? raw.displayName ?? raw.name ?? '').trim()
  const { contextWindow, maxTokens } = limitsOf(raw)
  const rate = formatRate(raw.points_multiplier ?? raw.pointsMultiplier ?? raw.rate)
  const category = String(raw.category ?? '').trim()
  const description = String(raw.description ?? '').trim()
  const vision = visionOf(raw)

  return {
    id,
    ...(name ? { name } : {}),
    ...(contextWindow ? { contextWindow } : {}),
    ...(maxTokens ? { maxTokens } : {}),
    ...(rate ? { rate } : {}),
    ...(category ? { category } : {}),
    ...(description ? { description } : {}),
    ...(vision === undefined ? {} : { vision }),
    ...(raw.is_default === true || raw.isDefault === true ? { isDefault: true } : {}),
  }
}

/**
 * 拉账号模型目录。失败抛错，调用方退回缓存/兜底表。
 *
 * @param {{token:string, installId?:string, deviceId?:string, appVersion?:string,
 *          language?:string, timeoutMs?:number, fetchImpl?:typeof fetch}} input
 * @returns {Promise<{version:string, models:object[]}>}
 */
export async function fetchModelOptions({
  token,
  installId = '',
  deviceId = '',
  appVersion = '3.1.1',
  language = 'zh-CN',
  timeoutMs = 15_000,
  fetchImpl = globalThis.fetch,
}) {
  if (!token) throw new Error('没有 TeleAgent 登录态')

  const url = new URL(MODEL_OPTIONS_URL)
  url.searchParams.set('language', language)
  const headers = buildCatalogHeaders({ token, installId, deviceId, appVersion })

  const res = await fetchImpl(url.toString(), {
    method: 'GET',
    headers,
    signal: typeof AbortSignal?.timeout === 'function' ? AbortSignal.timeout(timeoutMs) : undefined,
  })
  const text = await res.text()
  let json = null
  try { json = text ? JSON.parse(text) : null } catch { /* 下面统一报错 */ }

  if (!res.ok) {
    const message = json?.message ?? json?.msg ?? text.slice(0, 200)
    throw new Error(`模型目录 HTTP ${res.status}${message ? `：${message}` : ''}`)
  }
  if (json === null) throw new Error('模型目录返回的不是 JSON（登录态可能已失效）')

  const code = json?.code ?? json?.responseCode
  if (code !== undefined && Number(code) !== 0 && Number(code) !== 200 && json?.success !== true) {
    throw new Error(`模型目录 code=${code} ${json?.message ?? json?.msg ?? ''}`.trim())
  }

  const models = modelsOfResponse(json)
    .map(normalizeModelOption)
    .filter(Boolean)
  if (models.length === 0) throw new Error('模型目录为空')

  return { version: String(json?.data?.version ?? json?.version ?? ''), models }
}
