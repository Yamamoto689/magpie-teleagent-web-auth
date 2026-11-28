/**
 * 插件自检：纯逻辑单测 + 一次真实聊天（走插件自己的 loader 路径）。
 *
 * 用法：node test.mjs            —— 只跑单测
 *       node test.mjs --live     —— 单测 + 一次真实聊天
 */
import assert from 'node:assert/strict'
import crypto from 'node:crypto'

import { computeSignature, buildAuthHeaders, signedPathFrom, isUpstreamHost, TELEAI_SIGNED_PATH } from './lib/sign.mjs'
import { parseClaims, inspectToken, extractOperationToken } from './lib/credential.mjs'
import { normalizeUpstreamBody, normalizeEffort } from './lib/effort.mjs'
import { buildModels, MODELS } from './lib/models.mjs'
import { pickLoginCookie } from './lib/browser.mjs'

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
test('五个模型都在，且 lite/nano 的输出上限是 16384', () => {
  assert.equal(MODELS.length, 5)
  const built = buildModels()
  assert.equal(built['chat-lite'].limit.output, 16384)
  assert.equal(built['chat-nano'].limit.output, 16384)
  assert.equal(built['chat-pro'].limit.output, 65536)
  // 只有实测支持图片的模型声明 image
  assert.ok(built['chat-pro'].modalities.input.includes('image'))
  assert.ok(!built['chat-flagship'].modalities.input.includes('image'))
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
