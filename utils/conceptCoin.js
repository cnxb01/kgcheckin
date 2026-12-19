/**
 * 酷狗概念币自动签到模块
 *
 * 功能（移植自 EchoMusic 插件 kugou-concept-sign 的「签到领概念币」部分，并按 2026-12 线上协议修正）：
 *   1. 每日签到：sign_state 取当日签到凭证 → signon 签到
 *   2. 概念币任务：system/infos 拉任务列表 → check_risk 取 tk → submit 提交，直到任务次数上限
 *   3. 每日抽奖：lottery/info 有剩余机会时自动抽完
 *   4. 查询概念币余额（user/info），用于计算净增
 *
 * 鉴权说明：yutc/youth 接口对签名参数（appid / clientver / salt / 设备 mid、dfid）很敏感，
 * 同一份登录 token 只有部分组合被接受，其余返回 errcode=11002「请先登录」。
 * 因此这里内置多套签名配置（H5 概念版 / 安卓标准 / iOS 概念版 / 安卓 lite），
 * 开跑前先用 user/info 探测一次，选可用的那套，并把探测结果打印出来。
 *
 * 直接请求 gateway.kugou.com，不依赖本地 api 服务（本地 api 的 platform 是全局环境变量，
 * 切 lite 会影响会员接口）。
 */
import crypto from 'node:crypto'
import { printBlue, printGreen, printRed, printYellow, printGrey } from './colorOut.js'
import { delay } from './utils.js'

const HOST = 'https://gateway.kugou.com'

const SALT_WEB = 'NVPh5oo715z5DIWAeQlhMDsWXXQV4hwt' // 概念版 H5（appid 3114 / srcappid 2919）
const SALT_IOS = 'ovEFNp9SKfiU4IhZHPxpro0nnp0jLiUb' // 概念版 iOS（appid 3114 / clientver 12480）
const SALT_ANDROID = 'OIlwieks28dk2k092lksi2UIkp' // 安卓标准（appid 1005，与本地 api 领 VIP 同源）
const SALT_LITE = 'LnT6xpN3khm36zse0QzvmgTZ3waWdRSA' // 安卓 lite（appid 3116，原插件所用）

const NET_TIMEOUT_MS = 12000
const TASK_GAP_MS = 400
const LOTTERY_SAFE = 20
const TASK_RETRY_SAFE = 80

const PATHS = {
  userInfo: '/yutc/youth/v1/user/info',
  signState: '/yutc/youth/v1/task/sign_state',
  signon: '/yutc/youth/v1/task/signon',
  infos: '/yutc/youth/v1/system/infos',
  profile: '/yutc/youth/v1/system/profile',
  checkRisk: '/yutc/youth/v1/task/check_risk',
  submit: '/yutc/youth/v1/task/submit',
  lotteryInfo: '/yutc/youth/v1/lottery/info',
}

/**
 * 鉴权配置候选（依次探测，第一个被网关接受的即采用）。
 * 概念版 Web/H5 放最前：kgcheckin 的二维码登录拿到的就是 H5 登录令牌。
 */
const PROFILES = [
  { name: 'h5-3114', kind: 'h5' },
  { name: 'android-1005', kind: 'android' },
  { name: 'ios-3114', kind: 'ios' },
  { name: 'lite-3116', kind: 'lite' },
]

// 视为「今日已完成/不可领」的确定码
const KNOWN_DONE_CODES = [50003, 50031, 11005, 11006, 130012, 30002, 304001, 131001, 61016, 130011, 30014]
// 需真机广告票据（uni_verify_str）才能推进的任务，纯协议无法完成，直接跳过
const NEED_AD_TICKET_TASKS = new Set(['2191'])
// 旧插件固定渠道（仅在 system/infos 拿不到任务列表时兜底）
const FALLBACK_COIN_TASKS = [
  { id: '9', name: '刷创意视频', max: 12 },
  { id: '45', name: '直达广告任务', max: 10 },
  { id: '2011', name: '隐藏任务2011', max: 6 },
  { id: '2018', name: '隐藏任务2018', max: 6 },
  { id: '2019', name: '隐藏任务2019', max: 6 },
  { id: '1139', name: '隐藏任务1139', max: 6 },
]

function md5(text) {
  return crypto.createHash('md5').update(String(text), 'utf8').digest('hex')
}

/** 签名：md5(salt + 按 key 排序的 k=v 拼接 + body + salt) */
function sign(params, dataStr, salt) {
  const keys = Object.keys(params)
    .filter((k) => k !== 'signature')
    .sort()
  const flat = keys.map((k) => `${k}=${params[k]}`).join('')
  return md5(`${salt}${flat}${dataStr || ''}${salt}`)
}

function queryString(params) {
  return Object.keys(params)
    .map((k) => `${k}=${encodeURIComponent(params[k])}`)
    .join('&')
}

/* ---------------- 设备标识（mid / dfid） ---------------- */

/**
 * 概念版接口要求带设备 mid / dfid。USERINFO 里没有时用 token+userid 派生一组稳定的假设备号；
 * 如账号对象里给了 mid/dfid，或设置了环境变量 CONCEPT_MID / CONCEPT_DFID，则优先用真实值。
 */
function deviceOf(user) {
  const uid = String(user.userid || '')
  let dfid = String(user.dfid || process.env.CONCEPT_DFID || '')
  let mid = String(user.mid || process.env.CONCEPT_MID || '')
  if (!mid || !dfid) {
    const seed = `${user.token || ''}#${uid}`
    if (!mid) mid = (md5('mid#' + seed) + md5('mid2#' + seed)).slice(0, 40)
    if (!dfid) dfid = '2' + md5('dfid#' + seed).slice(0, 22)
  }
  return { mid, dfid }
}

/* ---------------- 请求构造（按 profile 切换参数） ---------------- */

function buildParams(profile, user, dev, extras) {
  const uid = String(user.userid || '')
  const token = String(user.token || '')
  const sec = Math.floor(Date.now() / 1000)
  let params
  let salt
  let headers

  if (profile.kind === 'h5') {
    params = {
      srcappid: 2919,
      clientver: 12530,
      clienttime: String(Date.now()),
      mid: dev.mid,
      uuid: dev.mid,
      dfid: dev.dfid,
      appid: 3114,
      userid: uid,
      token: token,
      from: 'client',
    }
    salt = SALT_WEB
    headers = {
      'User-Agent': 'IPhone-12530-WebACKGetData',
      'KG-THash': '000000010dc79eac',
      'KG-Rec': '1',
      'KG-RC': '1',
      'KG-RFB': '0',
      'KG-FAKE': uid,
      'UNI-UserAgent': 'iOS27.2-Phone12530-1008-0-WiFi',
      Accept: '*/*',
    }
  } else if (profile.kind === 'ios') {
    params = {
      appid: 3114,
      clientver: 12480,
      clienttime: sec,
      mid: dev.mid,
      uuid: dev.mid,
      dfid: dev.dfid,
      kugouid: uid,
      userid: uid,
      clienttoken: token,
      token: token,
      platform: 'ios',
      from: 'client',
      source: 1,
    }
    salt = SALT_IOS
    headers = { 'User-Agent': 'iOS-12480' }
  } else if (profile.kind === 'android') {
    params = {
      dfid: dev.dfid,
      mid: dev.mid,
      uuid: md5(dev.dfid + dev.mid),
      appid: 1005,
      clientver: 20489,
      clienttime: sec,
      userid: uid,
      token: token,
    }
    salt = SALT_ANDROID
    headers = {
      'User-Agent': 'Android15-1070-11083-46-0-DiscoveryDRADProtocol-wifi',
      dfid: dev.dfid,
      mid: dev.mid,
      clienttime: String(sec),
    }
  } else {
    // lite-3116：原插件那套（Android 概念版）
    params = {
      dfid: dev.dfid,
      mid: dev.mid,
      uuid: '-',
      appid: 3116,
      clientver: 11440,
      clienttime: sec,
      token: token,
      userid: uid,
    }
    salt = SALT_LITE
    headers = {
      'User-Agent': 'Android15-1070-11083-46-0-DiscoveryDRADProtocol-wifi',
      dfid: dev.dfid,
      mid: dev.mid,
      clienttime: String(sec),
      'kg-rc': '1',
      'kg-thash': '5d816a0',
      'kg-rec': '1',
      'kg-rf': 'B9EDA08A64250DEFFBCADDEE00F8F25F',
    }
  }

  if (extras) {
    for (const key of Object.keys(extras)) params[key] = extras[key]
  }
  return { params, salt, headers }
}

/** 发一条带签名的请求；网络错误/超时重试 2 次。返回 { http, json } */
async function request(profile, user, dev, method, apiPath, { query = {}, body } = {}) {
  const { params, salt, headers } = buildParams(profile, user, dev, query)
  const bodyStr = body === undefined ? '' : JSON.stringify(body)
  params.signature = sign(params, bodyStr, salt)
  const url = `${HOST}${apiPath}?${queryString(params)}`
  const finalHeaders = { ...headers }
  if (body !== undefined) finalHeaders['content-type'] = 'application/json; charset=utf-8'

  let lastError
  for (let attempt = 0; attempt < 3; attempt++) {
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), NET_TIMEOUT_MS)
    try {
      const resp = await fetch(url, {
        method,
        headers: finalHeaders,
        body: body === undefined ? undefined : bodyStr,
        signal: controller.signal,
      })
      const text = await resp.text()
      clearTimeout(timer)
      let json = null
      try {
        json = text ? JSON.parse(text) : null
      } catch (_) {
        json = null
      }
      return { http: resp.status, json }
    } catch (err) {
      clearTimeout(timer)
      lastError = err
      if (attempt < 2) await delay(1000 * (attempt + 1))
    }
  }
  throw lastError
}

/** 统一取 json（解析失败给空对象） */
function jOf(res) {
  return res && res.json && typeof res.json === 'object' ? res.json : {}
}

/** 接口是否成功（errcode=0 或 status=1） */
function okOf(res) {
  const j = jOf(res)
  return j.errcode === 0 || j.status === 1 || j.error_code === 0 || j.err_code === 0
}

function errOf(res) {
  const j = jOf(res)
  const code = j.errcode !== undefined ? j.errcode : j.error_code !== undefined ? j.error_code : j.status
  const text = j.error || j.errmsg || j.msg || j.message || ''
  return `${text}${text ? ' ' : ''}(errcode=${code === undefined ? '未知' : code})`
}

/* ---------------- 鉴权探测 ---------------- */

function profileQuery(profile, extra) {
  // H5 的 user/info 习惯带 spec=31&h5=1（参考公开实现）
  const base = profile.kind === 'h5' ? { spec: '31', h5: '1' } : {}
  return extra ? { ...base, ...extra } : base
}

async function detectProfile(user, dev) {
  const forced = String(process.env.CONCEPT_PROFILE || '').trim()
  const candidates = forced ? [...PROFILES].sort((a, b) => (a.name === forced ? -1 : b.name === forced ? 1 : 0)) : PROFILES
  const trail = []
  for (const profile of candidates) {
    try {
      const res = await request(profile, user, dev, 'GET', PATHS.userInfo, { query: profileQuery(profile) })
      const j = jOf(res)
      const ok = okOf(res)
      // 只记错误码，不带服务端的「请先登录」文案：探测某套参数失败不代表 token 失效
      const detail = ok ? 'OK' : String(j.errcode !== undefined ? j.errcode : 'http' + res.http)
      trail.push(`${profile.name}=${detail}`)
      if (ok) return { profile, trail }
    } catch (err) {
      trail.push(`${profile.name}=ERR(${err && err.message ? err.message : err})`)
    }
  }
  return { profile: null, trail }
}

/* ---------------- 每日签到 ---------------- */

async function dailySignon(ctx) {
  const { profile, user, dev } = ctx
  try {
    const st = await request(profile, user, dev, 'GET', PATHS.signState)
    const json = jOf(st)
    const list = json.data && Array.isArray(json.data.list) ? json.data.list : null
    if (!list) return { status: 'skip', text: `签到状态不可用（${errOf(st)}）` }
    const today = list.find((item) => item && Number(item.today) === 1)
    if (!today) return { status: 'skip', text: '今日无待签到项' }
    if (Number(today.state) === 1) return { status: 'already', text: '今日已签到' }
    if (!today.code) return { status: 'skip', text: '签到凭证缺失（已跳过）' }

    // 新协议 body 用 source:'1'；老插件用 '-'，先按新协议，失败再试旧值
    let lastRes = null
    for (const source of ['1', '-']) {
      const body = { code: String(today.code), source }
      if (today.double_code) body.double_code = today.double_code
      lastRes = await request(profile, user, dev, 'POST', PATHS.signon, { body })
      if (okOf(lastRes)) break
      const rj = jOf(lastRes)
      if (rj.errcode !== undefined && rj.errcode !== 11001 && rj.errcode !== 20006) break
    }
    const result = jOf(lastRes)
    if (okOf(lastRes)) {
      const data = result.data || {}
      const coins = data.awards ? Number(data.awards.coins || 0) : 0
      const days = data.sign_days ? `，累计 ${data.sign_days} 天` : ''
      const coinText = coins ? ` +${coins} 币` : ''
      return { status: 'success', text: `每日签到成功${coinText}${days}` }
    }
    if (result && KNOWN_DONE_CODES.includes(result.errcode)) {
      return { status: 'already', text: '今日签到已达成' }
    }
    return { status: 'fail', text: `签到失败：${errOf(lastRes)}` }
  } catch (err) {
    return { status: 'fail', text: `签到异常：${err && err.message ? err.message : String(err)}` }
  }
}

/* ---------------- 概念币任务 ---------------- */

/** 新版接口：system/infos 拉任务列表，每项 { profile:{taskid,name,open}, state:{done_count,max_done_count,...} } */
async function fetchInfosTasks(ctx) {
  try {
    const channel = ctx.profile.kind === 'h5' ? '12530' : ctx.profile.kind === 'ios' ? '12480' : '20489'
    const res = await request(ctx.profile, ctx.user, ctx.dev, 'GET', PATHS.infos, {
      query: {
        with_top_cards: '1',
        spec: '15',
        channel,
        source: '1',
        appver: '1000',
        retain_task_count: '0',
        pagename: 'netearn',
      },
    })
    const json = jOf(res)
    const raw = json.data && Array.isArray(json.data.tasks) ? json.data.tasks : null
    if (!raw) return null
    const tasks = []
    for (const item of raw) {
      if (!item) continue
      const p = item.profile || {}
      const s = item.state || {}
      const id = p.taskid !== undefined && p.taskid !== null ? String(p.taskid) : ''
      if (!id) continue
      tasks.push({
        id,
        name: String(p.name || `任务${id}`),
        open: p.open,
        max: Number(s.max_done_count || 0),
        done: Number(s.done_count || 0),
        nextAward: Number(s.next_award_time || 0),
        serverTime: Number(s.server_time || 0),
      })
    }
    return tasks
  } catch (_) {
    return null
  }
}

/** 旧协议兜底：system/profile → 把返回里的任务数组挑出来 */
function parseProfileFlow(json) {
  if (!json || typeof json !== 'object') return null
  const data = json.data && typeof json.data === 'object' ? json.data : json
  const candidates = [data.tasks, data.task_list, data.taskList, data.activities, data.list, data.items]
  const tasks = candidates.find((item) => Array.isArray(item) && item.length)
  if (!tasks) return null
  const out = []
  for (const task of tasks) {
    if (!task || typeof task !== 'object') continue
    if (task.open === 0 || task.offline === 1) continue
    let rawId = null
    if (task.taskid !== undefined && task.taskid !== null && task.taskid !== '') rawId = task.taskid
    else if (task.task_id !== undefined && task.task_id !== null && task.task_id !== '') rawId = task.task_id
    else if (task.id !== undefined && task.id !== null && task.id !== '') rawId = task.id
    const id = rawId === null ? null : Number(rawId)
    if (id === null || Number.isNaN(id)) continue
    out.push({ id: String(id), name: String(task.name || task.title || `任务${id}`), open: 1, max: 0, done: 0, nextAward: 0, serverTime: 0 })
  }
  return out.length ? out : null
}

async function fetchProfileTasks(ctx) {
  try {
    const res = await request(ctx.profile, ctx.user, ctx.dev, 'GET', PATHS.profile)
    return parseProfileFlow(jOf(res))
  } catch (_) {
    return null
  }
}

/** 新协议提交：check_risk 取 tk → submit {actionType, taskid, tk} */
async function checkRisk(ctx, taskid) {
  const res = await request(ctx.profile, ctx.user, ctx.dev, 'GET', PATHS.checkRisk, { query: { taskid: String(taskid) } })
  const j = jOf(res)
  const tk = j.tk !== undefined && j.tk !== '' ? String(j.tk) : j.data && j.data.tk ? String(j.data.tk) : ''
  return { tk, res, err: errOf(res) }
}

async function submitTask(ctx, taskid, tk) {
  const body = tk
    ? { actionType: '1', taskid: String(taskid), tk: String(tk) }
    : { taskid: String(taskid), is_double: false }
  const res = await request(ctx.profile, ctx.user, ctx.dev, 'POST', PATHS.submit, { body })
  const j = jOf(res)
  const data = j.data || {}
  const awards = data.awards || {}
  const state = data.state || {}
  return {
    ok: okOf(res),
    coins: Number(awards.coins || state.coins || j.awards_coins || 0),
    err: errOf(res),
    code: j.errcode,
    res,
  }
}

/** 跑单个任务：先 check_risk+tk 提交；拿不到 tk 时退回旧式 {taskid,is_double:false} 提交 */
async function runTask(ctx, task) {
  let got = 0
  let coins = 0
  let lastErr = ''
  let exhausted = false
  const repeatable = task.max === 0 || task.max > 1
  const limit = task.max > 0 ? Math.max(0, task.max - task.done) : TASK_RETRY_SAFE
  let failCount = 0

  for (let i = 0; i < limit; i++) {
    let sub = null
    try {
      const cr = await checkRisk(ctx, task.id)
      sub = await submitTask(ctx, task.id, cr.tk)
    } catch (err) {
      lastErr = `网络异常（${err && err.message ? err.message : String(err)}）`
      if (repeatable && failCount < 2) {
        failCount++
        await delay(500)
        continue
      }
      break
    }
    if (sub.ok) {
      failCount = 0
      got++
      coins += sub.coins
      if (task.max === 1 || !repeatable) break
      await delay(TASK_GAP_MS)
      continue
    }
    lastErr = sub.err
    const code = sub.code
    if (code === 50003) {
      exhausted = true
      break
    }
    if (code === undefined || code === null) {
      if (repeatable && failCount < 2) {
        failCount++
        await delay(500)
        continue
      }
      break
    }
    // 明确的「不可领/已完成」码直接停；其余未知码重试一次后停
    if (!KNOWN_DONE_CODES.includes(code) && repeatable && failCount < 1) {
      failCount++
      await delay(500)
      continue
    }
    break
  }
  return { got, coins, lastErr, exhausted }
}

/* ---------------- 概念币余额 / 每日抽奖 ---------------- */

async function getCoinBalance(ctx) {
  try {
    const res = await request(ctx.profile, ctx.user, ctx.dev, 'GET', PATHS.userInfo, { query: profileQuery(ctx.profile) })
    const json = jOf(res)
    if (okOf(res)) {
      const account = json.data && json.data.account
      if (account) return Number(account.balance_coins) || 0
    }
  } catch (_) {
    /* 查询失败不影响主流程 */
  }
  return null
}

function pickLotteryState(data) {
  const state = (data && data.state) || {}
  const profile = (data && data.profile) || {}
  const gifts = Array.isArray(profile._gifts)
    ? profile._gifts.map((gift) => ({ id: gift.id, type: gift.type, num: gift.num, name: gift.name || '' }))
    : []
  const rawChances =
    state.lottery && state.lottery.chances !== undefined && state.lottery.chances !== null
      ? state.lottery.chances
      : data && (data.chance !== undefined ? data.chance : data.times !== undefined ? data.times : data.left_times)
  return {
    chances: rawChances !== undefined && rawChances !== null ? Number(rawChances) || 0 : 0,
    gifts,
  }
}

async function drawLottery(ctx) {
  let info
  try {
    const res = await request(ctx.profile, ctx.user, ctx.dev, 'GET', PATHS.lotteryInfo)
    const json = jOf(res)
    if (!okOf(res) || !json.data) return { drew: 0, chances: 0, error: '' }
    info = pickLotteryState(json.data)
  } catch (err) {
    return { drew: 0, chances: 0, error: err && err.message ? err.message : String(err) }
  }
  if (info.chances < 1) return { drew: 0, chances: 0, error: '' }
  if (!info.gifts.length) return { drew: 0, chances: info.chances, error: '奖项池为空' }

  const pool = info.gifts.map((gift) =>
    gift.name ? { id: gift.id, type: gift.type, num: gift.num, name: gift.name } : { id: gift.id, type: gift.type, num: gift.num }
  )
  let drew = 0
  let chances = info.chances
  for (let i = 0; i < LOTTERY_SAFE && chances >= 1; i++) {
    let res
    try {
      res = await request(ctx.profile, ctx.user, ctx.dev, 'POST', PATHS.submit, {
        body: { taskid: '1107', source: 'draw', lottery_pool: pool },
      })
    } catch (err) {
      return { drew, chances, error: `抽奖网络异常：${err && err.message ? err.message : String(err)}` }
    }
    const json = jOf(res)
    if (!okOf(res) || !json.data) break
    const st = json.data.state || {}
    const next = st.lottery && st.lottery.chances
    chances = next !== undefined && next !== null ? Number(next) || 0 : Math.max(0, chances - 1)
    drew++
    await delay(TASK_GAP_MS)
  }
  return { drew, chances, error: '' }
}

/* ---------------- 总入口 ---------------- */

/**
 * 为单个账号执行一次完整的概念币签到。
 * 不抛异常：每步失败都会落到 result.errors，避免影响主流程的 VIP 领取。
 * @param {{ userid: string|number, token: string, mid?: string, dfid?: string }} user
 */
async function claimConceptCoin(user) {
  const result = {
    ok: true,
    profile: '',
    signon: '',
    tasks: [],
    tasksClaimed: 0,
    tasksCoins: 0,
    drawn: 0,
    balanceBefore: null,
    balanceAfter: null,
    errors: [],
  }

  const dev = deviceOf(user)
  const detected = await detectProfile(user, dev)
  if (!detected.profile) {
    const text = `鉴权失败：所有候选签名参数均被拒绝（${detected.trail.join('；')}）`
    printRed(`【概念币】${text}`)
    printYellow('【概念币】11002 表示该套签名参数不接受当前 token，不等于 token 已过期；若全部被拒，请确认扫码登录的是酷狗概念版（或重新登录后再试）')
    result.ok = false
    result.errors.push(text)
    return result
  }
  const profile = detected.profile
  result.profile = profile.name
  printGreen(`【概念币】鉴权通过：${profile.name} 签名参数`)
  // 探测明细默认不展示；需要排查时设 CONCEPT_DEBUG=1
  if (String(process.env.CONCEPT_DEBUG || '').trim()) {
    printGrey(`【概念币】鉴权探测明细：${detected.trail.join('；')}`)
  }
  const ctx = { profile, user, dev }

  result.balanceBefore = await getCoinBalance(ctx)

  // 1) 每日签到
  const signon = await dailySignon(ctx)
  result.signon = signon.text
  if (signon.status === 'success') printGreen(`【概念币】${signon.text}`)
  else if (signon.status === 'fail') {
    printRed(`【概念币】${signon.text}`)
    result.errors.push(signon.text)
  } else printYellow(`【概念币】${signon.text}`)

  // 2) 概念币任务：优先新版 system/infos；拿不到列表再退回旧版 profile + 固定渠道
  let tasks = await fetchInfosTasks(ctx)
  if (!tasks || !tasks.length) {
    const legacy = await fetchProfileTasks(ctx)
    tasks = (legacy || []).map((t) => ({ ...t }))
    const seen = new Set(tasks.map((t) => t.id))
    for (const t of FALLBACK_COIN_TASKS) {
      if (!seen.has(t.id)) {
        seen.add(t.id)
        tasks.push({ ...t, open: 1, done: 0, nextAward: 0, serverTime: 0 })
      }
    }
  }

  // 把服务端返回的任务与进度打一行，便于区分「任务都已完成」和「接口没下发任务」
  if (tasks.length) {
    const brief = tasks.map((t) => {
      const progress = t.max > 0 ? `${t.done}/${t.max}` : `${t.done}`
      const flag = t.open === 0 ? '，未开放' : t.max > 0 && t.done >= t.max ? '，已完成' : ''
      return `${t.name || '任务' + t.id} ${progress}${flag}`
    })
    printYellow(`【概念币】任务列表 ${tasks.length} 项：${brief.join('；')}`)
  } else {
    printYellow('【概念币】任务列表为空（尝试固定渠道兜底）')
  }

  for (const task of tasks) {
    if (task.open === 0) continue
    if (task.max > 0 && task.done >= task.max) continue
    if (NEED_AD_TICKET_TASKS.has(task.id)) {
      printYellow(`【概念币】任务「${task.name}」需真机广告票据，跳过`)
      continue
    }
    if (task.id === '1105' && task.nextAward && task.serverTime && task.nextAward > task.serverTime) {
      printYellow(`【概念币】定时任务「${task.name}」还差 ${task.nextAward - task.serverTime} 秒，跳过`)
      continue
    }
    const claimed = await runTask(ctx, task)
    result.tasksClaimed += claimed.got
    result.tasksCoins += claimed.coins
    result.tasks.push({ id: task.id, name: task.name, got: claimed.got, coins: claimed.coins, stop: claimed.lastErr })
    if (claimed.got > 0) {
      printGreen(`【概念币】任务「${task.name}」领取 ${claimed.got} 次${claimed.coins ? `，+${claimed.coins} 币` : ''}`)
    } else if (claimed.exhausted) {
      printBlue(`【概念币】任务「${task.name}」已达今日上限`)
    } else if (claimed.lastErr) {
      printYellow(`【概念币】任务「${task.name}」跳过：${claimed.lastErr}`)
    }
    await delay(300)
  }

  // 3) 每日抽奖（若任务流已把 1107 抽掉，这里 chances 为 0 自动跳过）
  const lottery = await drawLottery(ctx)
  result.drawn = lottery.drew
  if (lottery.drew > 0) printGreen(`【概念币】每日抽奖 ${lottery.drew} 次（剩余机会 ${lottery.chances}）`)
  else if (lottery.error) printYellow(`【概念币】抽奖跳过：${lottery.error}`)
  else if (lottery.chances < 1) printYellow('【概念币】今日无抽奖机会')
  if (lottery.error) result.errors.push(lottery.error)

  // 4) 余额结算
  result.balanceAfter = await getCoinBalance(ctx)
  if (result.balanceBefore !== null && result.balanceAfter !== null) {
    printBlue(`【概念币】余额 ${result.balanceBefore} → ${result.balanceAfter}（净增 ${result.balanceAfter - result.balanceBefore}）`)
  }
  if (signon.status === 'fail') result.ok = false
  return result
}

/** 把 claimConceptCoin 的结果压缩成一行，用于通知 */
function conceptSummaryOf(result) {
  if (!result) return '未执行'
  const parts = []
  if (result.signon) parts.push(result.signon)
  const gotNames = result.tasks.filter((item) => item.got > 0).map((item) => `${item.name}×${item.got}`)
  if (gotNames.length) {
    const coinText = result.tasksCoins > 0 ? `，约 ${result.tasksCoins} 币` : ''
    parts.push(`任务 ${result.tasksClaimed} 次${coinText}（${gotNames.join('、')}）`)
  } else parts.push('任务无可领')
  if (result.drawn > 0) parts.push(`抽奖 ${result.drawn} 次`)
  if (result.balanceBefore !== null && result.balanceAfter !== null) {
    parts.push(`余额 ${result.balanceBefore} → ${result.balanceAfter}`)
  }
  if (result.errors && result.errors.length) parts.push(`异常: ${result.errors.join('；')}`)
  return parts.join('；')
}

export { claimConceptCoin, conceptSummaryOf, dailySignon, drawLottery, getCoinBalance, parseProfileFlow, sign }
