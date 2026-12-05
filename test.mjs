/**
 * 插件自检：纯逻辑单测 + 一次真实聊天（走插件自己的 loader 路径）。
 *
 * 用法：node test.mjs            —— 只跑单测
 *       node test.mjs --live     —— 单测 + 一次真实聊天
 */
import assert from 'node:assert/strict'
import crypto from 'node:crypto'

import { computeSignature, buildAuthHeaders, signedPathFrom, isUpstreamHost, TELEAI_SIGNED_PATH } from './lib/sign.mjs'
import {
  parseClaims, inspectToken, extractOperationToken, canonicalClaims, tokenKind,
} from './lib/credential.mjs'
import { normalizeUpstreamBody, normalizeEffort } from './lib/effort.mjs'
import { buildModels, MODELS, mergeCatalogModels, isKnownModel } from './lib/models.mjs'
import { formatRate, modelsOfResponse, normalizeModelOption } from './lib/catalog.mjs'
import { pickLoginCookie } from './lib/browser.mjs'
import {
  refreshToken, needsRefresh, expiresAtOfToken, TOKEN_REFRESH_URL, REFRESH_LEAD_MS,
} from './lib/refresh.mjs'
import { _internal as pluginInternal } from './index.mjs'

let passed = 0
function test(name, fn) {
  try {
    fn()
    passed++
    console.log(`  ok  ${name}`)
  } catch (e) {
    console.error(`  FAIL ${name}: ${e.message}`)
    process.exitCode = 1
  }
}

// ---------------------------------------------------------------- 签名
test('签名是确定性的（同输入同输出）', () => {
  const input = {
    token: 'TENANT:aaa.bbb.ccc', installId: 'i-1', appVersion: '3.1.1',
    method: 'POST', pathname: TELEAI_SIGNED_PATH, ts: '1700000000', nonce: 'n-1', body: '{"a":1}',
  }
  assert.equal(computeSignature(input).signature, computeSignature(input).signature)
})

test('签名随 body / ts / nonce / installId 变化', () => {
  const base = {
    token: 'TENANT:aaa.bbb.ccc', installId: 'i-1', appVersion: '3.1.1',
    method: 'POST', pathname: TELEAI_SIGNED_PATH, ts: '1700000000', nonce: 'n-1', body: '{"a":1}',
  }
  const sig = computeSignature(base).signature
  assert.notEqual(sig, computeSignature({ ...base, body: '{"a":2}' }).signature)
  assert.notEqual(sig, computeSignature({ ...base, ts: '1700000001' }).signature)
  assert.notEqual(sig, computeSignature({ ...base, nonce: 'n-2' }).signature)
  assert.notEqual(sig, computeSignature({ ...base, installId: 'i-2' }).signature)
})

test('签名头带齐全部安全头', () => {
  const headers = buildAuthHeaders({ token: 'T:aaa.bbb.ccc', installId: 'i-1', deviceId: 'd-1' }, { body: '{}' })
  for (const key of [
    'X-Token', 'X-App-Version', 'X-Route-Target',
    'X-Superagent-Device-Id', 'X-Superagent-Install-Id', 'X-Superagent-Timestamp',
    'X-Superagent-Nonce', 'X-Superagent-Sign-Version', 'X-Superagent-Signature',
  ]) {
    assert.ok(headers[key], `缺少 ${key}`)
  }
  assert.equal(headers['X-Route-Target'], 'ops-gateway')
  assert.equal(headers['X-Superagent-Sign-Version'], 'v1')
})

test('签名用的 pathname 带 /superCowork/sapi 前缀', () => {
  assert.equal(
    signedPathFrom('https://agent.teleai.com.cn/superCowork/sapi/api/v1/chat/completions'),
    '/superCowork/sapi/api/v1/chat/completions',
  )
})

test('只允许发往上游自己', () => {
  assert.ok(isUpstreamHost('https://agent.teleai.com.cn/superCowork/sapi/api/v1/chat/completions'))
  assert.ok(!isUpstreamHost('https://agent.teleai.com.cn.evil.test/x'))
  assert.ok(!isUpstreamHost('http://agent.teleai.com.cn/x'))
  assert.ok(!isUpstreamHost('https://example.com/x'))
})

// ---------------------------------------------------------------- 凭据
test('JWT 声明解析（带 tenant 前缀）', () => {
  const payload = Buffer.from(JSON.stringify({ accountId: '123', accountName: 'u', exp: 1893456000 })).toString('base64url')
  const token = `TENANT:eyJhbGciOiJIUzI1NiJ9.${payload}.sig`
  const claims = parseClaims(token)
  assert.equal(claims.accountId, '123')
  assert.equal(claims.accountName, 'u')
})

test('过期 token 被拒绝', () => {
  const payload = Buffer.from(JSON.stringify({ accountId: '123', exp: 1000 })).toString('base64url')
  const r = inspectToken(`TENANT:eyJhbGciOiJIUzI1NiJ9.${payload}.sig`)
  assert.equal(r.ok, false)
  assert.match(r.reason, /过期/)
})

test('非 JWT 被拒绝', () => {
  assert.equal(inspectToken('hello').ok, false)
  assert.equal(inspectToken('').ok, false)
})

test('粘贴解析：整串 cookie / 裸 token 都认，其它 cookie 不认', () => {
  assert.equal(extractOperationToken('operationToken=abc.def.ghi; other=1'), 'abc.def.ghi')
  assert.equal(extractOperationToken('abc.def.ghi'), 'abc.def.ghi')
  assert.equal(extractOperationToken('operToken=xxx'), '')
  assert.equal(extractOperationToken(''), '')
})

test('登录态 cookie 认控制台域，且挑最长的那个', () => {
  const cookies = [
    { name: 'operationToken', value: 'short', domain: '.teleai.com.cn' },
    { name: 'operationToken', value: 'a-much-longer-value', domain: '.teleai.com.cn' },
    { name: 'operationToken', value: 'other-domain', domain: '.example.com' },
  ]
  assert.equal(pickLoginCookie(cookies), 'a-much-longer-value')
  assert.equal(pickLoginCookie([{ name: 'x', value: 'y', domain: '.teleai.com.cn' }]), '')
})

// ---------------------------------------------------------------- 思考档位
test('档位归一化', () => {
  assert.equal(normalizeEffort('low'), 'low')
  assert.equal(normalizeEffort('high'), 'high')
  assert.equal(normalizeEffort('max'), 'max')
  assert.equal(normalizeEffort('medium'), 'high')
  assert.equal(normalizeEffort('minimal'), 'low')
  assert.equal(normalizeEffort('off'), null)
  assert.equal(normalizeEffort('none'), null)
})

test('关闭思考的写法会被删掉整个字段', () => {
  const r = normalizeUpstreamBody(JSON.stringify({ model: 'chat-flash', reasoning_effort: 'off', messages: [] }))
  assert.equal(r.changed, true)
  const parsed = JSON.parse(r.body)
  assert.equal('reasoning_effort' in parsed, false)
})

test('不合法的档位被换成合法的', () => {
  const r = normalizeUpstreamBody(JSON.stringify({ model: 'chat-flash', reasoning_effort: 'medium' }))
  assert.equal(JSON.parse(r.body).reasoning_effort, 'high')
})

test('没有思考字段时原样返回同一个字符串', () => {
  const raw = JSON.stringify({ model: 'chat-flash', messages: [{ role: 'user', content: 'hi' }] })
  const r = normalizeUpstreamBody(raw)
  assert.equal(r.changed, false)
  assert.equal(r.body, raw)
})

// ---------------------------------------------------------------- 模型
test('兜底目录有全部模型，且 lite/nano 的输出上限是 16384', () => {
  assert.equal(MODELS.length, 6)
  const built = buildModels()
  assert.equal(built['chat-lite'].limit.output, 16384)
  assert.equal(built['chat-nano'].limit.output, 16384)
  assert.equal(built['chat-pro'].limit.output, 65536)
  // 只有实测支持图片的模型声明 image
  assert.ok(built['chat-pro'].modalities.input.includes('image'))
  assert.ok(!built['chat-flagship'].modalities.input.includes('image'))
})

test('xing4.1-preview 在兜底目录里，1M 上下文 / 128K 输出 / 纯文本', () => {
  const built = buildModels()
  const model = built['xing4.1-preview']
  assert.ok(model, '缺少 xing4.1-preview')
  assert.equal(model.limit.context, 1024000)
  assert.equal(model.limit.output, 128000)
  assert.ok(!model.modalities.input.includes('image'))
  assert.equal(model.tag, 'frontier')
  assert.equal(model.rate, undefined)
  assert.ok(isKnownModel('Xing4.1-Preview'), '模型 id 应大小写不敏感')
})

test('model-options 的条目能解析成模型描述', () => {
  const option = normalizeModelOption({
    category: 'frontier',
    model: 'xing4.1-preview',
    display_name: '星辰 4.1 Preview',
    points_multiplier: 1.5,
  })
  assert.equal(option.id, 'xing4.1-preview')
  assert.equal(option.name, '星辰 4.1 Preview')
  assert.equal(option.rate, 'x1.5')
  assert.equal(option.category, 'frontier')

  const merged = mergeCatalogModels([option])
  assert.equal(merged.length, 1)
  assert.equal(merged[0].contextWindow, 1024000, '兜底上下文应补上')
  assert.equal(merged[0].maxTokens, 128000, '兜底输出上限应补上')
  assert.equal(merged[0].vision, false)
})

test('model-options 的 context_limit 对象（真实形状）能被解析', () => {
  const option = normalizeModelOption({
    model: 'xing4.1-preview',
    category: 'frontier',
    display_name: 'Xing4.1-Preview',
    context_limit: { input: 896000, output: 128000, context: 1024000 },
    capabilities: { input: { text: true, image: false }, output: { text: true } },
    points_multiplier: '',
  })
  assert.equal(option.contextWindow, 1024000)
  assert.equal(option.maxTokens, 128000)
  assert.equal(option.vision, false)
  assert.equal(option.rate, undefined, '空倍率表示免费，不写 rate')

  const merged = mergeCatalogModels([option])
  assert.equal(merged[0].contextWindow, 1024000)
  assert.equal(merged[0].maxTokens, 128000)
})

test('目录里新模型只参考上游的图片能力，已知模型仍以实测为准', () => {
  const known = normalizeModelOption({
    model: 'chat-pro',
    display_name: '智能',
    capabilities: { input: { image: false } },
  })
  // chat-pro 实测能看图，目录说不能 → 仍按实测
  assert.equal(mergeCatalogModels([known])[0].vision, true)

  const fresh = normalizeModelOption({
    model: 'qwen4-max',
    display_name: 'Qwen4-Max',
    category: 'frontier',
    capabilities: { input: { image: true } },
  })
  assert.equal(mergeCatalogModels([fresh])[0].vision, true)
  assert.equal(mergeCatalogModels([fresh])[0].category, 'frontier')
})

test('model-options 的几种响应外套都能取到 models', () => {
  const list = [{ model: 'chat-flash' }]
  assert.deepEqual(modelsOfResponse({ data: { models: list } }), list)
  assert.deepEqual(modelsOfResponse({ data: list }), list)
  assert.deepEqual(modelsOfResponse(list), list)
  assert.deepEqual(modelsOfResponse({ data: { version: '1' } }), [])
})

test('点数倍率写法归一化', () => {
  assert.equal(formatRate('0.6'), 'x0.6')
  assert.equal(formatRate('x0.6'), 'x0.6')
  assert.equal(formatRate(1), 'x1')
  assert.equal(formatRate(0), '')
  assert.equal(formatRate(null), '')
})

// ---------------------------------------------------------------- 续期
/** 造一个假 JWT（签名不校验，只看声明） */
function mkTok(claims = {}) {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url')
  const payload = Buffer.from(JSON.stringify({ accountId: 'acc-1', ...claims })).toString('base64url')
  return `TENANT:${header}.${payload}.sig`
}

test('只有进入 24 小时内才主动续期', () => {
  const now = 1_800_000_000_000
  assert.equal(needsRefresh(mkTok({ exp: Math.floor((now + 7 * 86400_000) / 1000) }), now), false)
  assert.equal(needsRefresh(mkTok({ exp: Math.floor((now + REFRESH_LEAD_MS - 60_000) / 1000) }), now), true)
  // 没有 exp 的凭据不猜：宁可继续用
  assert.equal(needsRefresh(mkTok({}), now), false)
})

test('expiresAtOfToken 能处理 tenant 前缀', () => {
  assert.equal(expiresAtOfToken(mkTok({ exp: 1893456000 })), 1893456000 * 1000)
  assert.equal(expiresAtOfToken('not-a-jwt'), undefined)
})

test('续期请求：空 body + X-Token/X-Timestamp/X-Nonce，能解析 accessToken', async () => {
  let seen = null
  const fetchImpl = async (url, init) => {
    seen = { url, init }
    return new Response(JSON.stringify({
      code: 200,
      data: { accessToken: mkTok({ exp: 1893456000 }), expiresIn: 604799, absoluteExpiresAt: 1893456000000 },
    }), { status: 200, headers: { 'Content-Type': 'application/json' } })
  }
  const r = await refreshToken({
    token: 'TENANT:aaa.bbb.ccc', deviceId: 'dev-1', appVersion: '3.1.1',
    fetchImpl, nowMs: 1_800_000_000_000, nonce: 'nonce-1',
  })
  assert.equal(r.ok, true)
  assert.equal(r.expiresIn, 604799)
  assert.equal(r.absoluteExpiresAt, 1893456000000)
  assert.equal(seen.url, TOKEN_REFRESH_URL)
  assert.equal(seen.init.method, 'POST')
  assert.equal(seen.init.body, '')
  assert.equal(seen.init.headers['X-Token'], 'TENANT:aaa.bbb.ccc')
  assert.equal(seen.init.headers['X-SuperAgent-Device-Id'], 'dev-1')
  assert.equal(seen.init.headers['X-Timestamp'], '1800000000')
  assert.equal(seen.init.headers['X-Nonce'], 'nonce-1')
})

test('续期终止码（40112–40116 / 401）标记 terminal', async () => {
  for (const code of [40112, 40116]) {
    const r = await refreshToken({
      token: 't', fetchImpl: async () => new Response(JSON.stringify({ code, message: 'gone' }), { status: 200 }),
    })
    assert.equal(r.ok, false)
    assert.equal(r.terminal, true, `code ${code} 应是终止`)
  }
  const unauthorized = await refreshToken({
    token: 't', fetchImpl: async () => new Response('', { status: 401 }),
  })
  assert.equal(unauthorized.ok, false)
  assert.equal(unauthorized.terminal, true)
})

test('续期响应没有 accessToken 时失败', async () => {
  const r = await refreshToken({
    token: 't', fetchImpl: async () => new Response(JSON.stringify({ code: 200, data: {} }), { status: 200 }),
  })
  assert.equal(r.ok, false)
  assert.match(r.error, /accessToken/)
})

// ---------------------------------------------------------------- 声明映射
test('带连字符的 x-aicloud-* 声明映射成 accountId/userId', () => {
  const claims = canonicalClaims({
    'x-aicloud-account-id': 'acc-9',
    'x-aicloud-user-id': 'user-9',
    'x-aicloud-user-type': 'personal',
  })
  assert.equal(claims.accountId, 'acc-9')
  assert.equal(claims.userId, 'user-9')
  // 原始 claim 保留
  assert.equal(claims['x-aicloud-user-type'], 'personal')

  const token = mkTok({ 'x-aicloud-account-id': 'acc-9', exp: 1893456000 })
  const checked = inspectToken(token)
  assert.equal(checked.ok, true)
  assert.equal(checked.claims.accountId, 'acc-9')
})

test('tokenKind 只做提示：当前可用的 portal 形状不被当成 sso', () => {
  assert.equal(tokenKind(mkTok({ exp: 1893456000 })), 'portal')
  assert.equal(tokenKind(mkTok({ tokenType: 'uc_auth_token_ty' })), 'sso')
  assert.equal(tokenKind('not-a-jwt'), 'opaque')
})

// ---------------------------------------------------------------- 错误翻译
async function errorResponse(status, body) {
  return pluginInternal.explainFailure(new Response(JSON.stringify(body), {
    status, headers: { 'Content-Type': 'application/json' },
  }))
}

test('40108 invalid token：保留登录态并给出重登提示', async () => {
  const res = await errorResponse(401, { code: 40108, message: 'invalid token' })
  assert.equal(res.headers.get('x-magpie-sign-in'), 'kept')
  const body = await res.json()
  assert.match(body.error.message, /重新登录/)
  assert.match(body.error.message, /401 invalid token/)
})

test('40109 封禁 / 40110 停用 / 40104 签名错误都保留登录态', async () => {
  for (const [status, body] of [
    [403, { code: 40109, message: 'current user is banned' }],
    [401, { code: 40110, message: 'account disabled' }],
    [401, { code: 40104, message: 'invalid signature' }],
    [401, { code: 40112, message: 'renewal gone' }],
  ]) {
    const res = await errorResponse(status, body)
    assert.equal(res.headers.get('x-magpie-sign-in'), 'kept', `${body.code} 应保留`)
  }
})

test('其它 401 / 非 401 原样返回（不碰流式响应）', async () => {
  const other = new Response('{"code":99999}', { status: 401 })
  assert.equal(await pluginInternal.explainFailure(other), other)

  const server = new Response('boom', { status: 500 })
  assert.equal(await pluginInternal.explainFailure(server), server)
})

test('saysInvalidToken 只认 token 失效，不认签名错误', async () => {
  assert.equal(await pluginInternal.saysInvalidToken(new Response('{"code":40108,"message":"invalid token"}', { status: 401 })), true)
  assert.equal(await pluginInternal.saysInvalidToken(new Response('{"code":40104,"message":"invalid signature"}', { status: 401 })), false)
  assert.equal(await pluginInternal.saysInvalidToken(new Response('{"message":"token is expired"}', { status: 401 })), true)
})

test('凭据来源：同账号取更晚过期；换账号永远以 magpie 记录为准', () => {
  const oldTok = mkTok({ accountId: 'a', exp: 1893456000 })
  const newTok = mkTok({ accountId: 'a', exp: 1899999999 })
  assert.equal(pluginInternal.preferNewerToken(oldTok, newTok), newTok, '续期后的文件应胜出')
  assert.equal(pluginInternal.preferNewerToken(newTok, oldTok), newTok, '旧文件不该覆盖新记录')

  const otherAccount = mkTok({ accountId: 'b', exp: 1999999999 })
  assert.equal(
    pluginInternal.preferNewerToken(oldTok, otherAccount),
    oldTok,
    '账号不同时应保留 magpie 记录里的账号',
  )
  assert.equal(pluginInternal.preferNewerToken('', oldTok), oldTok)
  assert.equal(pluginInternal.preferNewerToken(oldTok, ''), oldTok)
})

console.log(`\n单测通过 ${passed} 项`)

// ---------------------------------------------------------------- 真实聊天
if (process.argv.includes('--live')) {
  const { default: plugin } = await import('./index.mjs')
  const { readDeviceIdentity, stateDir } = await import('./lib/credential.mjs')
  const token = process.env.TELEAGENT_TOKEN ?? ''
  if (!token) {
    console.error('\n--live 需要 TELEAGENT_TOKEN 环境变量（网页端的 operationToken）')
    process.exit(2)
  }
  const p = await plugin({})
  const loader = await p.auth.loader(async () => ({ type: 'oauth', access: token, accountId: 'live' }))
  const res = await loader.fetch(`${loader.baseURL}/chat/completions`, {
    method: 'POST',
    body: JSON.stringify({
      model: 'chat-flash',
      messages: [{ role: 'user', content: '回复两个字：收到' }],
      max_tokens: 4000,
    }),
  })
  const text = await res.text()
  console.log(`\n真实聊天 HTTP ${res.status}: ${text.slice(0, 300)}`)
  if (res.status !== 200) process.exitCode = 1
}
