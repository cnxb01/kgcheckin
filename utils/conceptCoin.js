/**
 * 酷狗概念币自动签到模块
 *
 * 移植自 EchoMusic 插件 kugou-concept-sign 的「签到领概念币」部分：
 *   1. 每日签到：sign_state 取当日签到凭证 → signon 签到（累计天数）
 *   2. 概念币任务：system/profile 动态任务 + 固定渠道，逐个提交 task/submit 直到 50003 上限
 *   3. 每日抽奖：lottery/info 取剩余机会与奖池 → 以 taskid=1107 抽完
 *   4. 查询概念币余额（user/info），用于计算净增
 *
 * 接口走 concept 版（lite）签名：appid=3116、clientver=11440、
 * salt=LnT6xpN3khm36zse0QzvmgTZ3waWdRSA，请求直接发往 gateway.kugou.com，
 * 不依赖本地 api 服务（本地 api 的 platform 是全局环境变量，切 lite 会影响会员接口）。
 */
import crypto from 'node:crypto'
import { printBlue, printGreen, printRed, printYellow } from './colorOut.js'
import { delay } from './utils.js'

const SALT_LITE = 'LnT6xpN3khm36zse0QzvmgTZ3waWdRSA'
const APPID = 3116
const CLIENTVER = 11440
const BASE = 'https://gateway.kugou.com'
const UA = 'Android15-1070-11083-46-0-DiscoveryDRADProtocol-wifi'
const NET_TIMEOUT_MS = 12000
const COIN_TASK_SAFE = 80
const TASK_GAP_MS = 400
const LOTTERY_TASKID = 1107
const LOTTERY_SAFE = 20
const SIGNON_PATH = '/yutc/youth/v1/task/signon'
const SIGN_STATE_PATH = '/yutc/youth/v1/task/sign_state'
const SUBMIT_PATH = '/yutc/youth/v1/task/submit'
const PROFILE_PATH = '/yutc/youth/v1/system/profile'
const LOTTERY_INFO_PATH = '/yutc/youth/v1/lottery/info'
const USER_INFO_PATH = '/yutc/youth/v1/user/info'

// 概念币直领渠道（每日重置、可反复叠加；errcode=50003 表示今日已达上限）
const COIN_TASKS = [
  { id: 9, name: '刷创意视频', max: 12 },
  { id: 45, name: '直达广告任务', max: 10 },
  { id: 2011, name: '隐藏任务2011', max: 6 },
  { id: 2018, name: '隐藏任务2018', max: 6 },
  { id: 2019, name: '隐藏任务2019', max: 6 },
  { id: 1139, name: '隐藏任务1139', max: 6 },
]

// 视为「今日已完成/不可领」的确定码
const KNOWN_DONE_CODES = [50003, 50031, 11005, 11006, 130012, 30002, 304001, 131001, 61016, 130011]

function md5(text) {
  return crypto.createHash('md5').update(String(text), 'utf8').digest('hex')
}

/** lite 签名：md5(salt + 按 key 排序的 k=v 拼接 + body + salt) */
function sign(params, dataStr) {
  const keys = Object.keys(params).sort()
  let text = ''
  for (const key of keys) text += `${key}=${params[key]}`
  return md5(`${SALT_LITE}${text}${dataStr || ''}${SALT_LITE}`)
}

function queryString(params) {
  return Object.keys(params)
    .map((key) => `${encodeURIComponent(key)}=${encodeURIComponent(params[key])}`)
    .join('&')
}

function pickJson(res) {
  return res && res.json && typeof res.json === 'object' ? res.json : {}
}

/**
 * 向 gateway.kugou.com 发一条带 lite 签名的请求。
 * 网络异常/超时重试 2 次；返回 { status, json }，解析失败时 json 为 null。
 */
async function kirRequest(user, { path, method = 'GET', query = {}, body }) {
  const dfid = String(user.dfid || process.env.CONCEPT_DFID || '-')
  const mid = String(user.mid || `${md5(dfid)}${md5(dfid).slice(0, 7)}`)
  const clienttime = Math.floor(Date.now() / 1000)
  const params = {
    dfid,
    mid,
    uuid: '-',
    appid: APPID,
    clientver: CLIENTVER,
    clienttime,
    token: String(user.token || ''),
    userid: String(user.userid || ''),
    ...query,
  }
  const dataStr = body === undefined ? '' : JSON.stringify(body)
  params.signature = sign(params, dataStr)
  const url = `${BASE}${path}?${queryString(params)}`
  const headers = {
    'User-Agent': UA,
    dfid,
    mid,
    clienttime: String(clienttime),
    'kg-rc': '1',
    'kg-thash': '5d816a0',
    'kg-rec': '1',
    'kg-rf': 'B9EDA08A64250DEFFBCADDEE00F8F25F',
  }
  if (body !== undefined) headers['content-type'] = 'application/json; charset=utf-8'

  let lastError
  for (let attempt = 0; attempt < 3; attempt++) {
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), NET_TIMEOUT_MS)
    try {
      const resp = await fetch(url, {
        method,
        headers,
        body: body === undefined ? undefined : dataStr,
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
      return { status: resp.status, json }
    } catch (err) {
      clearTimeout(timer)
      lastError = err
      if (attempt < 2) await delay(1000 * (attempt + 1))
    }
  }
  throw lastError
}

/* ---------------- 每日签到 ---------------- */

async function dailySignon(user) {
  try {
    const stateRes = await kirRequest(user, { path: SIGN_STATE_PATH, query: { from: 'client' } })
    const json = pickJson(stateRes)
    if (String(json.status) !== '1' || !json.data || !Array.isArray(json.data.list)) {
      return { status: 'skip', text: '签到状态不可用（已跳过）' }
    }
    const todayItem = json.data.list.find((item) => item && Number(item.today) === 1)
    if (!todayItem) return { status: 'skip', text: '今日无待签到项' }
    if (Number(todayItem.state) === 1) return { status: 'already', text: '今日已签到' }
    if (!todayItem.code) return { status: 'skip', text: '签到凭证缺失（已跳过）' }

    const body = { code: todayItem.code, source: '-' }
    if (todayItem.double_code) body.double_code = todayItem.double_code
    const signRes = await kirRequest(user, { path: SIGNON_PATH, method: 'POST', query: { from: 'client' }, body })
    const result = pickJson(signRes)
    const ok =
      String(result.status) === '1' ||
      result.errcode === 0 ||
      result.err_code === 0 ||
      result.error_code === 0
    if (ok) {
      const days = result.data && result.data.sign_days ? `，累计 ${result.data.sign_days} 天` : ''
      return { status: 'success', text: `每日签到成功${days}` }
    }
    if (KNOWN_DONE_CODES.includes(result.errcode)) {
      return { status: 'already', text: '今日签到已达成' }
    }
    return { status: 'fail', text: `签到失败（errcode=${result.errcode === undefined ? '未知' : result.errcode}）` }
  } catch (err) {
    return { status: 'fail', text: `签到异常：${err && err.message ? err.message : String(err)}` }
  }
}

/* ---------------- 概念币任务 ---------------- */

/** 从 system/profile 响应里挑出任务数组并分类（coin / vip / sign） */
function parseProfileFlow(json) {
  if (!json || typeof json !== 'object') return null
  try {
    const data = json.data && typeof json.data === 'object' ? json.data : json
    const candidates = [
      data.tasks,
      data.task_list,
      data.taskList,
      data.activities,
      data.list,
      data.items,
      data.task_info,
      data.taskInfo,
      data.user_tasks,
      data.reward_tasks,
    ]
    let tasks = candidates.find((item) => Array.isArray(item) && item.length)
    if (!tasks) {
      for (const key of Object.keys(data)) {
        const value = data[key]
        if (
          Array.isArray(value) &&
          value.length &&
          value[0] &&
          typeof value[0] === 'object' &&
          ('taskid' in value[0] || 'task_id' in value[0] || 'award_coins' in value[0] || ('award' in value[0] && 'name' in value[0]))
        ) {
          tasks = value
          break
        }
      }
    }
    if (!Array.isArray(tasks) || !tasks.length) return null
    const coinTasks = []
    const vipTasks = []
    const signTasks = []
    for (const task of tasks) {
      if (!task || typeof task !== 'object') continue
      if (task.open === 0 || task.offline === 1) continue
      let rawId = null
      if (task.taskid !== undefined && task.taskid !== null && task.taskid !== '') rawId = task.taskid
      else if (task.task_id !== undefined && task.task_id !== null && task.task_id !== '') rawId = task.task_id
      else if (task.id !== undefined && task.id !== null && task.id !== '') rawId = task.id
      const id = rawId === null ? null : Number(rawId)
      if (id === null || Number.isNaN(id)) continue
      const name = String(task.name || task.title || task.task_name || task.taskName || `任务${id}`)
      const awardType = Number(task.award_type === undefined ? -1 : task.award_type)
      const votext = `${String(task.reward_type === undefined ? task.award_type : task.reward_type)} ${String(task.reward || task.award || task.award_desc || task.desc || task.reward_desc || '')}`
      const isVip = /会员|时长|vip|VIP|剩余.?天|天数/.test(votext) && !/币|coins?|积分/.test(votext)
      const entry = { id, name }
      if (awardType === 25 || /每日签到|每日打卡|签到得/.test(votext)) signTasks.push(entry)
      else if (isVip) vipTasks.push(entry)
      else coinTasks.push(entry)
    }
    if (!coinTasks.length && !vipTasks.length && !signTasks.length) return null
    return { coinTasks, vipTasks, signTasks }
  } catch (_) {
    return null
  }
}

async function fetchProfileTasks(user) {
  try {
    const res = await kirRequest(user, { path: PROFILE_PATH })
    return parseProfileFlow(pickJson(res))
  } catch (_) {
    return null
  }
}

/** 动态任务优先，再补固定渠道，去重 */
function mergeCoinTasks(dyn) {
  const out = []
  const seen = new Set()
  for (const task of (dyn && dyn.coinTasks) || []) {
    if (!task || seen.has(task.id)) continue
    seen.add(task.id)
    out.push({ id: task.id, name: task.name, max: 6, dyn: true })
  }
  for (const task of COIN_TASKS) {
    if (seen.has(task.id)) continue
    seen.add(task.id)
    out.push({ ...task })
  }
  return out
}

/** 单个任务连领直至服务端给上限（50003）或异常停止 */
async function claimCoinTask(user, task) {
  let got = 0
  let coins = 0
  let lastStop = ''
  let exhausted = false
  let failCnt = 0
  const repeatable = task.max === null || task.max === undefined || task.max > 1

  for (let round = 1; round <= COIN_TASK_SAFE; round++) {
    let json
    try {
      const res = await kirRequest(user, { path: SUBMIT_PATH, method: 'POST', body: { taskid: task.id, is_double: false } })
      json = pickJson(res)
    } catch (err) {
      lastStop = `网络异常（${err && err.message ? err.message : String(err)}）`
      if (repeatable && failCnt < 3) {
        failCnt++
        await delay(500)
        continue
      }
      break
    }
    if (json.errcode === 0) {
      failCnt = 0
      got++
      const winCoin =
        Number(json.award_coins) ||
        (json.data && json.data.awards && Number(json.data.awards.coins)) ||
        (json.data && json.data.awards && Number(json.data.awards.award)) ||
        (json.data && json.data.state && Number(json.data.state.last_coins)) ||
        0
      coins += winCoin
      if (task.max === 1) break
      await delay(TASK_GAP_MS)
      continue
    }
    const code = json.errcode
    if (code === 50003) {
      lastStop = '已达上限'
      exhausted = true
    } else if (code === undefined || code === null) {
      lastStop = '网络异常（无 errcode）'
    } else {
      lastStop = `不可领/领取失败（停止码 ${code}${json.msg ? ' ' + json.msg : ''}）`
    }
    if (code !== undefined && code !== null && code !== 50003) {
      failCnt++
      if (repeatable && failCnt < 3) {
        await delay(500)
        continue
      }
    }
    break
  }
  return { got, coins, lastStop, exhausted }
}

/* ---------------- 概念币余额 / 每日抽奖 ---------------- */

async function getCoinBalance(user) {
  try {
    const res = await kirRequest(user, { path: USER_INFO_PATH })
    const json = pickJson(res)
    if (String(json.status) === '1' && json.data && json.data.account) {
      return Number(json.data.account.balance_coins) || 0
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
  const rawChances = state.lottery && state.lottery.chances
  return {
    chances: rawChances !== undefined && rawChances !== null ? Number(rawChances) || 0 : 0,
    coins:
      state.coins !== undefined && state.coins !== null
        ? Number(state.coins) || 0
        : profile.coins !== undefined && profile.coins !== null
          ? Number(profile.coins) || 0
          : 0,
    gifts,
  }
}

async function drawLottery(user) {
  let info
  try {
    const res = await kirRequest(user, { path: LOTTERY_INFO_PATH })
    const json = pickJson(res)
    if (!json || json.errcode !== 0 || !json.data) return { drew: 0, chances: 0, error: '' }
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
    let json
    try {
      const res = await kirRequest(user, {
        path: SUBMIT_PATH,
        method: 'POST',
        body: { taskid: LOTTERY_TASKID, source: 'draw', lottery_pool: pool },
      })
      json = pickJson(res)
    } catch (err) {
      return { drew, chances, error: `抽奖网络异常：${err && err.message ? err.message : String(err)}` }
    }
    if (!json || json.errcode !== 0 || !json.data) break
    const state = json.data.state || {}
    const nextChances = state.lottery && state.lottery.chances
    chances = nextChances !== undefined && nextChances !== null ? Number(nextChances) || 0 : 0
    drew++
    await delay(TASK_GAP_MS)
  }
  return { drew, chances, error: '' }
}

/* ---------------- 总入口 ---------------- */

/**
 * 为单个账号执行一次完整的概念币签到。
 * 不抛异常：每步失败都会落到 result.errors / 对应字段，避免影响主流程的 VIP 领取。
 * @param {{ userid: string|number, token: string }} user
 */
async function claimConceptCoin(user) {
  const result = {
    ok: true,
    signon: '',
    tasks: [],
    drawn: 0,
    tasksClaimed: 0, // 任务领取总次数
    tasksCoins: 0, // 任务发放的概念币（按响应字段累加，接口没回字段时为 0，以余额净增为准）
    balanceBefore: null,
    balanceAfter: null,
    errors: [],
  }

  result.balanceBefore = await getCoinBalance(user)

  // 1) 每日签到
  const signon = await dailySignon(user)
  result.signon = signon.text
  if (signon.status === 'success') printGreen(`【概念币】${signon.text}`)
  else if (signon.status === 'fail') {
    printRed(`【概念币】${signon.text}`)
    result.errors.push(signon.text)
  } else printYellow(`【概念币】${signon.text}`)

  // 2) 概念币任务（动态 + 固定渠道）
  const dyn = await fetchProfileTasks(user)
  const tasks = mergeCoinTasks(dyn)
  for (const task of tasks) {
    const claimed = await claimCoinTask(user, task)
    result.tasksClaimed += claimed.got
    result.tasksCoins += claimed.coins
    result.tasks.push({ id: task.id, name: task.name, got: claimed.got, coins: claimed.coins, stop: claimed.lastStop })
    if (claimed.got > 0) {
      printGreen(`【概念币】任务「${task.name}」领取 ${claimed.got} 次${claimed.coins ? `，约 ${claimed.coins} 币` : ''}`)
    } else if (!claimed.exhausted && claimed.lastStop) {
      printYellow(`【概念币】任务「${task.name}」跳过：${claimed.lastStop}`)
    }
    if (claimed.exhausted) printBlue(`【概念币】任务「${task.name}」已达今日上限`)
    await delay(300)
  }

  // 3) 每日抽奖
  const lottery = await drawLottery(user)
  result.drawn = lottery.drew
  if (lottery.drew > 0) printGreen(`【概念币】每日抽奖 ${lottery.drew} 次（剩余机会 ${lottery.chances}）`)
  else if (lottery.error) printYellow(`【概念币】抽奖跳过：${lottery.error}`)
  else if (lottery.chances < 1) printYellow('【概念币】今日无抽奖机会')
  if (lottery.error) result.errors.push(lottery.error)

  // 4) 余额
  result.balanceAfter = await getCoinBalance(user)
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
  const gotNames = result.tasks
    .filter((item) => item.got > 0)
    .map((item) => `${item.name}×${item.got}`)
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

export {
  claimConceptCoin,
  conceptSummaryOf,
  dailySignon,
  drawLottery,
  getCoinBalance,
  mergeCoinTasks,
  parseProfileFlow,
  sign,
}
