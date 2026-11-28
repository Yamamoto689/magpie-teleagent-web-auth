/**
 * magpie 插件的模型清单。
 *
 * TeleAgent 内置的 5 个模型（`NewApi` 供应商）：
 *
 *   chat-pro       智能  context 400000 / output 65536  图片 ✅
 *   chat-flagship  旗舰  context 400000 / output 65536  图片 ❌（400 code 1210）
 *   chat-flash     极速  context 400000 / output 65536  图片 ✅
 *   chat-lite      轻量  context 100000 / output 16384  图片 ❌（200 但内容无关）
 *   chat-nano      轻速  context 100000 / output 16384  图片 ❌（400 不是多模态模型）
 *
 * 图片能力是实测结论，不是上游目录的声明：以客户端自己的目录为准会写错
 * （它把 chat-pro / chat-flash 标成不支持图片）。
 *
 * `contextWindow` / `maxTokens` 取自桌面端账号配置
 * （`~/.config/TeleAgent/users/<scope>/TeleAgent.jsonc` 的 `provider.NewApi.models`）。
 * 注意 chat-lite / chat-nano 的输出上限是 **16384**，不是 65536——这几个数不要统一。
 */
import { ACCEPTED_EFFORTS, DEFAULT_EFFORT } from './effort.mjs'

export const MODELS = [
  { id: 'chat-pro', name: '智能', contextWindow: 400_000, maxTokens: 65_536, rate: 'x0.6', vision: true },
  { id: 'chat-flagship', name: '旗舰', contextWindow: 400_000, maxTokens: 65_536, rate: 'x1.0', vision: false },
  { id: 'chat-flash', name: '极速', contextWindow: 400_000, maxTokens: 65_536, rate: 'x0.2', vision: true },
  { id: 'chat-lite', name: '轻量', contextWindow: 100_000, maxTokens: 16_384, rate: 'x0.5', vision: false },
  { id: 'chat-nano', name: '轻速', contextWindow: 100_000, maxTokens: 16_384, rate: 'x0.1', vision: false },
]

export const TELEAI_ACCEPTED_EFFORTS = ACCEPTED_EFFORTS
export const TELEAI_DEFAULT_EFFORT = DEFAULT_EFFORT

/** 支持图片输入的模型 id 集合 */
export const VISION_MODEL_IDS = MODELS.filter((m) => m.vision === true).map((m) => m.id)

/**
 * 把模型清单转成 OpenCode `Model`（magpie 的 `config` 钩子里的 `models`）。
 *
 * - `rate` 用厂商自己的写法（`x0.6`），magpie 会解析成倍率显示在选择器里；
 * - 只有实测支持视觉的模型才声明 `modalities.input.image`；
 * - `reasoning: true`：上游会返回 `reasoning_content`（实测有）；
 * - 思考档位：上游**只认 low / high / max**，且**不接受关闭思考**
 *   （「该模型始终思考，不支持关闭思考；请使用 low、high 或 max。」）。
 *   插件这一层没有声明档位的字段可用，所以档位在发请求前削（见 `lib/effort.mjs`）；
 * - `tool_call: true`：上游支持 tools。
 */
export function buildModels() {
  return Object.fromEntries(MODELS.map((m) => [m.id, {
    name: `${m.name} · ${m.rate}`,
    id: m.id,
    limit: { context: m.contextWindow, input: m.contextWindow, output: m.maxTokens },
    reasoning: true,
    tool_call: true,
    attachment: m.vision,
    modalities: { input: m.vision ? ['text', 'image'] : ['text'], output: ['text'] },
    interleaved: { field: 'reasoning_content' },
    rate: m.rate,
  }]))
}
