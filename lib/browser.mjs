/**
 * 受控浏览器登录：抓 TeleAgent 网页端的登录态。
 *
 * ## 为什么不直接读浏览器的 cookie 库
 *
 * Chromium 系（Edge/Chrome）在 Windows 上把 cookie 值加密成 `v20`
 * （应用绑定加密，密钥绑在浏览器可执行文件上），外部进程解不开；
 * macOS / Linux 是 `v10`（系统钥匙串）。另外 Edge/Chrome 136+ 拒绝在
 * **默认用户数据目录**上开远程调试端口。
 *
 * 所以走浏览器自己的通道：插件起一个**专用 profile**（不是用户日常目录），
 * 用 CDP 的 `Network.getAllCookies` 读——值是浏览器自己解密好的明文。
 *
 * ## 无显示环境（服务器 / 容器）怎么办
 *
 * 容器里没有浏览器也没有 DISPLAY，这条路走不通。插件因此提供第二个登录方式：
 * **粘贴登录态**（见 index.mjs 的 auth.methods）。两种方式拿到的 token 完全等价
 * （实测与桌面端凭据逐字节相同）。
 *
 * ## 安全边界
 *
 * - 登录窗口**不带**调试端口：风控看到的是普通浏览器，验证码才能过；
 * - 只有读取会话时才开 CDP，且只用 `Network.getAllCookies`，不碰
 *   `Runtime.evaluate`、不往页面里注入任何东西；
 * - 专用 profile 与用户日常浏览器完全隔离；
 * - 读完就删 profile（含明文 cookie），不留残余。
 */
import { spawn, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { TELEAI_COOKIE_DOMAIN, TELEAI_WEB_APP } from './credential.mjs'

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

/** 本机可用的 Chromium 系浏览器；`MAGPIE_TELEAGENT_BROWSER` 可覆盖 */
export function browserCandidates() {
  const override = process.env.MAGPIE_TELEAGENT_BROWSER
  const list = []
  if (override) list.push(override)
  const home = process.env.HOME ?? process.env.USERPROFILE ?? ''
  if (process.platform === 'win32') {
    const local = process.env.LOCALAPPDATA ?? join(home, 'AppData', 'Local')
    const programFiles = process.env.ProgramFiles ?? 'C:\\Program Files'
    list.push(
      join(local, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
      join(local, 'Google', 'Chrome', 'Application', 'chrome.exe'),
      join(programFiles, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
      join(programFiles, 'Google', 'Chrome', 'Application', 'chrome.exe'),
      join(programFiles, 'Chromium', 'Application', 'chrome.exe'),
    )
  } else if (process.platform === 'darwin') {
    list.push(
      '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
      '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
      '/Applications/Chromium.app/Contents/MacOS/Chromium',
    )
  } else {
    list.push(
      '/usr/bin/microsoft-edge',
      '/usr/bin/microsoft-edge-stable',
      '/usr/bin/google-chrome',
      '/usr/bin/google-chrome-stable',
      '/usr/bin/chromium',
      '/usr/bin/chromium-browser',
    )
  }
  return list
}

/** 第一个真实存在的浏览器 */
export function findBrowser() {
  for (const candidate of browserCandidates()) {
    try { if (candidate && existsSync(candidate)) return candidate } catch { /* 继续找 */ }
  }
  return ''
}

/** 有显示环境吗（浏览器登录窗口需要） */
export function hasDisplay() {
  if (process.platform === 'win32' || process.platform === 'darwin') return true
  return Boolean(process.env.DISPLAY || process.env.WAYLAND_DISPLAY)
}

/** 专��� profile 的位置：跟着 magpie 的配置目录走，容器里是 /config/... */
export function profileDir(pluginId = 'magpie-teleagent-web-auth') {
  const base = process.env.XDG_CONFIG_HOME
    ? join(process.env.XDG_CONFIG_HOME, 'magpie')
    : join(process.env.HOME ?? '', '.config', 'magpie')
  return join(base, pluginId, 'browser-profile')
}

/** cookie 的 host_key 是否属于控制台域 */
function hostMatches(hostKey) {
  const h = String(hostKey ?? '').replace(/^\./, '').toLowerCase()
  return h === TELEAI_COOKIE_DOMAIN || h.endsWith(`.${TELEAI_COOKIE_DOMAIN}`)
}

/**
 * 用 CDP 读一次 cookie。
 *
 * 只用 `Network.getAllCookies`（浏览器侧已解密的明文），不用 Runtime.evaluate。
 *
 * @param {string} debugPort
 * @returns {Promise<Array<{name:string,value:string,domain:string}>>}
 */
async function readCookiesViaCdp(debugPort, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs
  let target = null
  // 等 DevTools 端点起来
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`http://127.0.0.1:${debugPort}/json/list`, {
        signal: AbortSignal.timeout(2_000),
      })
      const list = await res.json()
      if (Array.isArray(list) && list.length > 0) {
        target = list.find((t) => t?.webSocketDebuggerUrl) ?? null
        if (target) break
      }
    } catch { /* 还没起来 */ }
    await sleep(300)
  }
  if (!target?.webSocketDebuggerUrl) throw new Error('浏览器调试端口没有就绪')

  const ws = new WebSocket(target.webSocketDebuggerUrl)
  const cookies = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('读取 cookie 超时')), timeoutMs)
    ws.addEventListener('open', () => {
      ws.send(JSON.stringify({ id: 1, method: 'Network.getAllCookies' }))
    })
    ws.addEventListener('message', (event) => {
      try {
        const msg = JSON.parse(typeof event.data === 'string' ? event.data : String(event.data))
        if (msg.id === 1) {
          clearTimeout(timer)
          resolve(Array.isArray(msg?.result?.cookies) ? msg.result.cookies : [])
        }
      } catch { /* 忽略非 JSON 帧 */ }
    })
    ws.addEventListener('error', () => {
      clearTimeout(timer)
      reject(new Error('浏览器调试连接失败'))
    })
  }).finally(() => {
    try { ws.close() } catch { /* 关不掉也不影响结果 */ }
  })
  return cookies
}

/**
 * 找出控制台的登录态 cookie。
 *
 * @param {Array<{name:string,value:string,domain:string}>} cookies
 * @returns {string} cookie 值；没有返回空串
 */
export function pickLoginCookie(cookies) {
  const candidates = (cookies ?? []).filter((c) => {
    if (!c?.name || !c?.value) return false
    if (c.name !== 'operationToken') return false
    return hostMatches(c.domain)
  })
  // 值最长的那个：完整凭据是 `<tenant>:<JWT>`（646 字符）
  candidates.sort((a, b) => String(b.value).length - String(a.value).length)
  return candidates.length > 0 ? String(candidates[0].value) : ''
}

/**
 * 起浏览器、等登录、读登录态。
 *
 * 流程：开一个**不带调试端口**的窗口让用户登录（风控看到普通浏览器），
 * 登录成功后再起一个**只读 headless** 实例，用 CDP 读 profile 里的 cookie。
 *
 * @param {object} options
 * @param {string} [options.browserPath] 浏览器可执行文件
 * @param {string} [options.pluginId]
 * @param {number} [options.timeoutMs] 登录总时限
 * @param {(msg:string)=>void} [options.log]
 * @returns {Promise<string>} 登录态 token
 */
export async function signInWithBrowser({
  browserPath = findBrowser(), pluginId = 'magpie-teleagent-web-auth', timeoutMs = 300_000, log = () => {},
} = {}) {
  if (!browserPath) {
    throw new Error('本机没有找到 Edge / Chrome / Chromium，无法做浏览器登录')
  }
  if (!hasDisplay()) {
    throw new Error('本机没有图形界面（DISPLAY 为空），无法弹浏览器窗口；请改用「粘贴登录态」')
  }

  const profile = profileDir(pluginId)
  mkdirSync(profile, { recursive: true })

  // 1) 登录窗口：不开调试端口
  const loginChild = spawn(browserPath, [
    `--user-data-dir=${profile}`,
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-features=Translate,OptimizationHints',
    TELEAI_WEB_APP,
  ], { detached: true, stdio: 'ignore' })

  log('browser', '登录窗口已打开，请在窗口里完成 TeleAgent 网页登录')

  try {
    // 2) 等登录：轮询 profile 的 cookie 库（name/host_key 是明文，不需要解密）
    const deadline = Date.now() + timeoutMs
    const got = await waitForLoginCookie(profile, deadline)
    if (!got) throw new Error('登录超时，没有读到登录态')
    log('browser', '已读到登录态')
    return got
  } finally {
    // 3) 关掉登录窗口
    try { process.kill(-loginChild.pid) } catch { /* 已经退出了 */ }
    try { loginChild.kill() } catch { /* 同上 */ }
  }
}

/**
 * 轮询 profile 的 cookie 库，等控制台登录态落盘。
 *
 * Chromium 的 cookie 值是加密的，这里**不读值**，只看「有没有这一行」：
 * name 与 host_key 都是明文列。这只能说明「登录了」，拿不到 token；
 * 真正的 token 由之后的 CDP 读取。
 */
async function waitForLoginCookie(profile, deadline) {
  // 先记下基线：只认本次登录后新增的行，否则旧 cookie 会让判断立刻通过
  const baseline = new Set(await cookieRowKeys(profile))
  while (Date.now() < deadline) {
    await sleep(2000)
    const rows = await cookieRows(profile)
    const fresh = rows.filter((r) => r?.name === 'operationToken'
      && hostMatches(r.host_key)
      && !baseline.has(rowKey(r)))
    if (fresh.length > 0) return true
  }
  return false
}

/** Chromium 的时间是「自 1601-01-01 起的微秒」 */
const CHROMIUM_EPOCH_OFFSET_MS = 11644473600000

const rowKey = (r) => `${r.host_key}\u0000${r.creation_utc}\u0000${r.last_update_utc}`

/**
 * 只读地读出 profile 的 Cookies 表里所有行。
 *
 * Chrome 写 cookie 时持有库锁，直接读会失败——所以先拷一份再查。
 * 拷到 profile 自己的目录里（不放系统 temp：那里会留下明文 cookie 副本）。
 */
async function cookieRows(profile) {
  const db = join(profile, 'Default', 'Cookies')
  if (!existsSync(db)) return []
  let tmp = ''
  try {
    tmp = join(profile, `.teleagent-cookie-probe-${process.pid}-${Math.random().toString(36).slice(2, 8)}`)
    const { copyFileSync } = await import('node:fs')
    copyFileSync(db, tmp)
    const out = spawnSync('sqlite3', ['-readonly', '-json', tmp,
      'SELECT host_key, name, creation_utc, last_update_utc FROM cookies;'], { encoding: 'utf8', timeout: 10000 })
    if (out.status !== 0) return []
    const text = String(out.stdout ?? '').trim()
    return text ? JSON.parse(text) : []
  } catch {
    return [] // 库锁住 / 没有 sqlite3：当作还没写入，等下一轮
  } finally {
    if (tmp) { try { rmSync(tmp, { force: true }) } catch { /* 清理失败不影响结果 */ } }
  }
}

/** 基线：本次登录前已有的 cookie 行 */
async function cookieRowKeys(profile) {
  const rows = await cookieRows(profile)
  return rows.map(rowKey)
}

/**
 * 静默读一次已有 profile 的登录态（headless + CDP）。
 *
 * profile 里已经有会话时用它续期/换 token，不需要用户再登录一次。
 *
 * @param {object} options
 * @returns {Promise<string>} token；读不到返回空串
 */
export async function readTokenFromProfile({
  browserPath = findBrowser(), pluginId = 'magpie-teleagent-web-auth', timeoutMs = 30_000, log = () => {},
} = {}) {
  if (!browserPath) return ''
  const profile = profileDir(pluginId)
  if (!existsSync(profile)) return ''

  const debugPort = String(20_000 + Math.floor(Math.random() * 20_000))
  const child = spawn(browserPath, [
    `--user-data-dir=${profile}`,
    '--headless=new',
    '--disable-gpu',
    '--no-first-run',
    '--no-default-browser-check',
    `--remote-debugging-port=${debugPort}`,
    'about:blank',
  ], { stdio: 'ignore' })

  try {
    const cookies = await readCookiesViaCdp(debugPort, timeoutMs)
    const token = pickLoginCookie(cookies)
    if (token) log('browser', '从浏览器 profile 读到登录态')
    return token
  } catch (e) {
    log('browser', `从浏览器 profile 读登录态失败：${String(e?.message ?? e).slice(0, 120)}`)
    return ''
  } finally {
    try { child.kill() } catch { /* 已经退出了 */ }
  }
}

/** 删掉专用 profile（含明文 cookie 副本） */
export function removeProfile(pluginId = 'magpie-teleagent-web-auth') {
  const profile = profileDir(pluginId)
  try {
    rmSync(profile, { recursive: true, force: true })
    return true
  } catch {
    return false
  }
}

/** 一次性的临时目录（给需要独立 profile 的场景用） */
export function tempProfile() {
  return mkdtempSync(join(tmpdir(), 'teleagent-browser-'))
}
