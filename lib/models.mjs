/**
 * magpie 插件的模型清单。
 *
 * TeleAgent 内置模型（`NewApi` 供应商）以及账号目录里能出现的新模型：
 *
 *   chat-pro        智能    context 400000 / output 65536  图片 ✅
 *   chat-flagship   旗舰    context 400000 / output 65536  图片 ❌（400 code 1210）
 *   chat-flash      极速    context 400000 / output 65536  图片 ✅
 *   chat-lite       轻量    context 100000 / output 16384  图片 ❌（200 但内容无关）
 *   chat-nano       轻速    context 100000 / output 16384  图片 ❌（400 不是多模态模型）
 *   xing4.1-preview 星辰 4.1 Preview
 *                           context 1024000 / output 128000 图片 ❌（纯文本）
 *
 * 前五个的 `contextWindow` / `maxTokens` 取自桌面端账号配置
 * （`~/.config/TeleAgent/users/<scope>/TeleAgent.jsonc` 的 `provider.NewApi.models`）。
 * 注意 chat-lite / chat-nano 的输出上限是 **16384**，不是 65536——这几个数不要统一。
 *
 * `xing4.1-preview` 是 2026-12 账号目录（`/api/v1/model-options`）里新增的
 * `category: "frontier"` 模型，不在旧的五模型清单里；旧 loader 会把它当未知
 * 模型直接 404。上下限取自天翼 AI 开放平台对 `Xing4.1-Preview` 的官方参数：
 * 上下文 1,024,000、最大输出 128,000、纯文本。目录里它返回
 * `context_limit: { input: 896000, output: 128000, context: 1024000 }`，
 * 这里的值用于目录请求失败时的兜底。
 *
 * 2026-12 目录还有 `qwen4-max` / `kimi-k3.1-pro-a`（同为 frontier，且声明支持
 * 图片），它们不写进这张兜底表——目录里的模型本来就该动态出现。
 *
 * 图片能力对五个内置模型是实测结论，不是上游目录的声明：以客户端自己的目录为
 * 准会写错（它把 chat-pro / chat-flash 标成不支持图片）。只有目录里新出现的
 * 模型才参考目录的 `capabilities.input.image`，没给就按纯文本处理。
 *
 * 目录会随账号上下架变化，所以 `provider.models` 会先拉
 * `/api/v1/model-options`（见 `lib/catalog.mjs`）；这张表只是未登录、
 * 拉取失败或目录缺字段时的兜底。
 */
import { ACCEPTED_EFFORTS, DEFAULT_EFFORT } from './effort.mjs'

export const MODELS = [
  { id: 'chat-pro', name: '智能', contextWindow: 400_000, maxTokens: 65_536, rate: 'x0.6', vision: true },
  { id: 'chat-flagship', name: '旗舰', contextWindow: 400_000, maxTokens: 65_536, rate: 'x1.0', vision: false },
  { id: 'chat-flash', name: '极速', contextWindow: 400_000, maxTokens: 65_536, rate: 'x0.2', vision: true },
  { id: 'chat-lite', name: '轻量', contextWindow: 100_000, maxTokens: 16_384, rate: 'x0.5', vision: false },
  { id: 'chat-nano', name: '轻速', contextWindow: 100_000, maxTokens: 16_384, rate: 'x0.1', vision: false },
  {
    id: 'xing4.1-preview',
    name: '星辰 4.1 Preview',
    contextWindow: 1_024_000,
    maxTokens: 128_000,
    rate: '',
    vision: false,
    category: 'frontier',
  },
]

export const TELEAI_ACCEPTED_EFFORTS = ACCEPTED_EFFORTS
export const TELEAI_DEFAULT_EFFORT = DEFAULT_EFFORT

/** 支持图片输入的模型 id 集合 */
export const VISION_MODEL_IDS = MODELS.filter((m) => m.vision === true).map((m) => m.id)

/** 兜底表里是否有这个模型（大小写不敏感，上游回显是 lower-case） */
export function isKnownModel(id) {
  const key = String(id ?? '').trim().toLowerCase()
  return key !== '' && MODELS.some((m) => m.id.toLowerCase() === key)
}

/**
 * 把账号目录（`lib/catalog.mjs` 的输出）和兜底表合并。
 *
 * - 目录给的值优先，缺的字段用兜底表补；
 * - 目录里的 id 保持上游写法（请求要用它），匹配兜底表时忽略大小写；
 * - 图片能力：已知模型只信本地实测表（上游目录把 chat-pro / chat-flash 也标成
 *   不支持图片）；目录里新出现的模型才参考 `capabilities.input.image`。
 *
 * @param {object[]} options
 * @returns {object[]}
 */
export function mergeCatalogModels(options) {
  const known = new Map(MODELS.map((m) => [m.id.toLowerCase(), m]))
  const merged = []
  const seen = new Set()

  for (const option of Array.isArray(options) ? options : []) {
    if (!option || typeof option !== 'object') continue
    const id = String(option.id ?? option.model ?? '').trim()
    if (!id) continue
    const key = id.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)

    const fallback = known.get(key) ?? {}
    const contextWindow = option.contextWindow ?? fallback.contextWindow ?? 400_000
    const maxTokens = option.maxTokens ?? fallback.maxTokens ?? 65_536
    const vision = typeof fallback.vision === 'boolean' ? fallback.vision : option.vision === true
    merged.push({
      id,
      name: option.name ?? fallback.name ?? id,
      contextWindow,
      maxTokens,
      rate: option.rate ?? fallback.rate ?? '',
      vision,
      ...(option.category ?? fallback.category ? { category: option.category ?? fallback.category } : {}),
      ...(option.description ?? fallback.description
        ? { description: option.description ?? fallback.description }
        : {}),
      ...(option.isDefault === true ? { isDefault: true } : {}),
    })
  }
  return merged
}

/**
 * 把模型清单转成 OpenCode `Model`（magpie 的 `config` 钩子里的 `models`）。
 *
 * - `rate` 用厂商自己的写法（`x0.6`），magpie 会解析成倍率显示在选择器里；
 * - `tag` 放上游目录的 `category`（如 `frontier`），magpie 会显示在模型名旁；
 * - 只有实测支持视觉的模型才声明 `modalities.input.image`；
 * - `reasoning: true`：上游会返回 `reasoning_content`（实测有）；
 * - 思考档位：上游**只认 low / high / max**，且**不接受关闭思考**
 *   （「该模型始终思考，不支持关闭思考；请使用 low、high 或 max。」）。
 *   插件这一层没有声明档位的字段可用，所以档位在发请求前削（见 `lib/effort.mjs`）；
 * - `tool_call: true`：上游支持 tools。
 *
 * @param {object[]} [list] 默认是兜底表；传目录合并后的清单即可动态更新
 */
export function buildModels(list = MODELS) {
  return Object.fromEntries(list.map((m) => {
    const model = {
      name: m.rate ? `${m.name} · ${m.rate}` : m.name,
      id: m.id,
      limit: { context: m.contextWindow, input: m.contextWindow, output: m.maxTokens },
      reasoning: true,
      tool_call: true,
      attachment: m.vision === true,
      modalities: { input: m.vision ? ['text', 'image'] : ['text'], output: ['text'] },
      interleaved: { field: 'reasoning_content' },
    }
    if (m.rate) model.rate = m.rate
    if (typeof m.category === 'string' && m.category.length > 0 && m.category.length <= 16) {
      model.tag = m.category
    }
    if (m.isDefault === true) model.default = true
    return [m.id, model]
  }))
}
