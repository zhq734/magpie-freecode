/**
 * FreeCode 对话桥：把一次 chat/completions 请求映射为 workspace 项目里的 prompt，
 * 订阅项目事件流（WS，失败回退轮询），转成 OpenAI chat.completion.chunk SSE 返回。
 * 创建者：zhenghq
 */
import { readFileSync, renameSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import {
  MAX_PROMPT_CHARS,
  MODEL_ID_RE,
  REASONING_PREFIX,
  SITE_ORIGIN,
  USER_AGENT,
  WS_EVENTS_BASE,
} from "./constants.mjs"
import { dpopHeaders, normalizeKey } from "./dpop.mjs"
import { expired, sleep } from "./oauth.mjs"
import { createApi } from "./api.mjs"
import { resolveImageFiles } from "./images.mjs"
import {
  composeTranscript,
  composeTurnText,
  contentText,
  createToolCallParser,
  fitPromptParts,
  normalizeMessages,
  normalizeTools,
  pendingAfterAssistant,
  renderToolsBlock,
  toolPolicy,
} from "./tools.mjs"

const WS_IDLE_TIMEOUT_MS = 180_000
const POLL_INTERVAL_MS = 1500
const POLL_MAX_FAILURES = 5
/** tool_calls 流式 arguments 分片长度（按 OpenAI 标准：首帧声明 id/name，arguments 随后增量下发） */
const TOOL_ARGUMENT_CHUNK = 64
/** 新建项目遇 20-project limit 时，单次请求最多自动回收的旧会话项目数 */
const PROJECT_RECYCLE_MAX = 3
/** 删除项目被限流（project_delete_rate_limited）时的默认等待：freecode 前端用 5s 起 */
const DELETE_RETRY_DEFAULT_MS = 5_000
/** 删除项目限流后最多等待 6 秒，避免一次请求阻塞过久 */
const DELETE_RETRY_MAX_WAIT_MS = 6_000

/**
 * 从 chat/completions 的 messages 中提取 system 文本、首条与最后一条 user 文本及归一化条目。
 * 参数 messages: 请求消息数组；返回 { system, firstUser, lastUser, userText, items }。
 */
export function extractPrompt(messages = []) {
  const { system, items, firstUser, lastUser } = normalizeMessages(messages)
  return { system, firstUser, lastUser, userText: lastUser, items }
}

/**
 * 计算会话指纹（system + 首条 user 的 SHA-256 前 24 位 hex），用于复用项目。
 * 参数 system: system 文本；参数 firstUser: 首条 user 文本；返回 hex 字符串。
 */
export async function sessionKey(system, firstUser) {
  const data = new TextEncoder().encode(`${system}\n---\n${firstUser}`)
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", data))
  return Array.from(digest.slice(0, 12), (b) => b.toString(16).padStart(2, "0")).join("")
}

/**
 * 剥掉思考摘要的前缀标记（[freecode:neon-summary]）。
 * 参数 text: 原始思考文本；返回剥掉前缀后的文本。
 */
export function stripReasoningPrefix(text) {
  const value = String(text ?? "")
  return value.startsWith(REASONING_PREFIX) ? value.slice(REASONING_PREFIX.length) : value
}

/**
 * 把 freecode 消息 usage 映射为 OpenAI usage 结构。
 * 参数 usage: { input, output, reasoning, cacheRead, cacheWrite }；
 * 返回 OpenAI 风格 usage（无 usage 时返回 null）。
 */
export function mapUsage(usage) {
  if (!usage || typeof usage !== "object") return null
  const input = Number(usage.input) || 0
  const output = Number(usage.output) || 0
  const reasoning = Number(usage.reasoning) || 0
  const cacheRead = Number(usage.cacheRead) || 0
  return {
    prompt_tokens: input,
    completion_tokens: output,
    total_tokens: input + output,
    prompt_tokens_details: { cached_tokens: cacheRead },
    completion_tokens_details: { reasoning_tokens: reasoning },
  }
}

/**
 * 从 assistant 消息中取正文文本（优先 text 字段，兜底 content 的 text 项）。
 * 参数 message: freecode 消息对象；返回正文字符串。
 */
function messageText(message) {
  if (typeof message?.text === "string" && message.text) return message.text
  if (Array.isArray(message?.content)) {
    return message.content.filter((part) => part?.type === "text").map((part) => String(part.text ?? "")).join("")
  }
  return ""
}

/**
 * 从 assistant 消息的 content 中提取 reasoning 项并拼成文本。
 * 参数 message: freecode 消息对象；返回剥掉前缀后的思考文本。
 */
function contentReasoning(message) {
  if (!Array.isArray(message?.content)) return ""
  return message.content
    .filter((part) => part?.type === "reasoning")
    .map((part) => stripRepeatedPrefix(String(part.text ?? "")))
    .filter(Boolean)
    .join("")
}

/**
 * 剥掉文本中出现的所有思考摘要前缀（防止多段拼接时前缀残留）。
 * 参数 text: 原始文本；返回清理后的文本。
 */
function stripRepeatedPrefix(text) {
  let value = String(text ?? "")
  while (value.startsWith(REASONING_PREFIX)) value = value.slice(REASONING_PREFIX.length)
  return value
}

/**
 * 构造 chat.completion.chunk 帧。
 * 参数 id: 流 ID；参数 created: 创建时间（秒）；参数 model: 模型 ID；
 * 参数 delta: 增量对象；参数 finishReason: 结束原因（默认 null）；
 * 返回 chunk 对象。
 */
export function chunk(id, created, model, delta, finishReason = null) {
  return {
    id,
    object: "chat.completion.chunk",
    created,
    model,
    choices: [{ index: 0, delta, finish_reason: finishReason }],
  }
}

/**
 * 把错误转为宿主可分类的非 200 JSON 响应。
 * 参数 error: Error（可带 status/code/resetAt/signIn）；
 * 返回 Response（401 时带 x-magpie-sign-in: expired）。
 */
export function errorResponse(error) {
  const status = Number.isFinite(Number(error?.status)) && Number(error.status) >= 400 && Number(error.status) < 600
    ? Number(error.status)
    : error?.signIn === "expired" ? 401 : 502
  const message = String(error?.message || error || "freecode 请求失败")
  const body = {
    error: {
      message,
      ...(error?.code ? { code: error.code } : {}),
      ...(error?.resetAt ? { resetAt: error.resetAt } : {}),
    },
  }
  const headers = { "content-type": "application/json; charset=utf-8" }
  if (error?.signIn === "expired") {
    body.signIn = "expired"
    headers["x-magpie-sign-in"] = "expired"
  }
  if (Number.isFinite(error?.resetAt) && error.resetAt > Date.now()) {
    headers["retry-after"] = String(Math.max(1, Math.ceil((error.resetAt - Date.now()) / 1000)))
  }
  return new Response(JSON.stringify(body), { status, headers })
}

/**
 * 创建会话映射存储（uid → sessionKey → projectId），落盘到插件数据目录 sessions.json。
 * 参数 directory: 插件数据目录（ctx.directory）；
 * 返回 { get, set, delete }。
 */
export function createSessionStore(directory) {
  const file = join(directory || ".", "sessions.json")
  let data = null
  let dirty = false
  /** 首次访问时读盘（损坏则重置为空） */
  function load() {
    if (data) return
    try {
      const parsed = JSON.parse(readFileSync(file, "utf8"))
      data = parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {}
    } catch {
      data = {}
    }
  }
  /** 原子写回（tmp + rename），失败静默（映射丢失只会新建项目） */
  function save() {
    if (!dirty) return
    try {
      const tmp = `${file}.${process.pid}.tmp`
      writeFileSync(tmp, JSON.stringify(data))
      renameSync(tmp, file)
      dirty = false
    } catch {}
  }
  return {
    /** 读取会话对应的 projectId（无则 null） */
    get(uid, key) {
      load()
      return data?.[uid]?.[key] || null
    },
    /** 记录会话 → projectId（可附带 toolFp 等元信息），并按时间淘汰超出 200 条的旧记录 */
    set(uid, key, projectId, meta = {}) {
      load()
      if (!data[uid] || typeof data[uid] !== "object") data[uid] = {}
      data[uid][key] = { projectId, at: Date.now(), ...meta }
      const keys = Object.keys(data[uid])
      if (keys.length > 200) {
        keys.sort((a, b) => (data[uid][a]?.at || 0) - (data[uid][b]?.at || 0))
        for (const old of keys.slice(0, keys.length - 200)) delete data[uid][old]
      }
      dirty = true
      save()
    },
    /** 删除会话映射 */
    delete(uid, key) {
      load()
      if (data?.[uid]) {
        delete data[uid][key]
        dirty = true
        save()
      }
    },
    /** 列出某账号的全部会话映射（按 at 从旧到新排序，供回收项目与复用项目内新建 chat） */
    entries(uid) {
      load()
      const map = data?.[uid]
      if (!map || typeof map !== "object") return []
      return Object.entries(map)
        .map(([key, value]) => ({
          key,
          projectId: value?.projectId ? String(value.projectId) : "",
          chatId: value?.chatId ? String(value.chatId) : "",
          at: Number(value?.at) || 0,
        }))
        .filter((item) => item.projectId)
        .sort((a, b) => a.at - b.at)
    },
  }
}

/**
 * 由首条用户消息生成项目名称（压成一行，最多 40 个字符）。
 * 参数 prompt: extractPrompt 的结果；返回项目名字符串。
 */
function projectName(prompt) {
  const raw = String(prompt?.firstUser || "").replace(/\[图片\][^\s]*/g, "图片").replace(/\s+/g, " ").trim()
  return raw ? Array.from(raw).slice(0, 40).join("") : "New chat"
}

/**
 * 取安全的 uid 片段（用于 sessions 顶层键与日志定位）。
 * 参数 auth: 凭据对象；返回字符串。
 */
function safeUid(auth) {
  const raw = auth?.uid || auth?.metadata?.userId || auth?.email || "default"
  return String(raw).replace(/[^A-Za-z0-9_.@-]/g, "_").slice(0, 64) || "default"
}

/**
 * 判断错误是否是 freecode 的账号项目总数上限（20-project limit）。
 * 参数 error: api.call 抛出的错误；返回布尔值。
 */
function isProjectLimit(error) {
  return /project limit/i.test(String(error?.message || ""))
}

/**
 * 判断错误是否是 freecode 每日新建项目配额耗尽（按出口网络计，北京时间次日 08:00 重置）。
 * 参数 error: api.call 抛出的错误；返回布尔值。
 */
function isDailyQuota(error) {
  return /too many projects have been created/i.test(String(error?.message || ""))
}

/**
 * 把每日新建项目配额错误转成 status=400 并透出上游原文
 * （避免宿主按 429 把整条路由冷却到次日重置时刻）。
 * 参数 error: api.call 抛出的错误；返回 Error。
 */
function dailyQuotaError(error) {
  return Object.assign(
    new Error(`freecode 今日新建项目配额已用完（北京时间次日 08:00 重置）；请继续使用已有会话，或在网页端已有项目内新建对话。上游原文：${error?.message || error}`),
    { status: 400, code: "project_daily_quota" },
  )
}

/**
 * 构造项目上限/回收失败错误：透出上游原文，status 固定 400
 * （避免宿主按 429 把整条路由冷却 10 分钟，用户删项目后可立即重试）。
 * 参数 message: 给用户的中文说明（含上游原文）；参数 code: 错误码；返回 Error。
 */
function projectLimitError(message, code) {
  return Object.assign(new Error(message), { status: 400, code })
}

/**
 * 回收一个最久未用的会话项目：DELETE 项目并清理映射；404 视为已不存在；
 * 删除被限流（project_delete_rate_limited）时按 retryAfterMs 等待后重试一次。
 * 参数 api: createApi 的返回值；参数 store: 会话存储；参数 uid: 账号；
 * 参数 candidate: store.entries 的一项（{ key, projectId }）；参数 signal: 取消信号；
 * 返回布尔值（true 表示确实删除/清理了映射）。
 */
async function recycleProject(api, store, uid, candidate, signal) {
  const path = `/projects/${encodeURIComponent(candidate.projectId)}`
  let removed = true
  /** 调 DELETE；404 视为项目已不存在（只清理映射） */
  const remove = async () => {
    try {
      await api.call("DELETE", path, { signal })
      removed = true
    } catch (error) {
      if (error?.status === 404) {
        removed = false
        return
      }
      throw error
    }
  }
  try {
    await remove()
  } catch (error) {
    if (error?.code !== "project_delete_rate_limited") throw error
    const waitMs = error?.resetAt
      ? Math.min(Math.max(error.resetAt - Date.now(), 0), DELETE_RETRY_MAX_WAIT_MS)
      : DELETE_RETRY_DEFAULT_MS
    await sleep(waitMs, signal)
    try {
      await remove()
    } catch (retryError) {
      throw projectLimitError(
        `freecode 删除旧项目被限流（${candidate.projectId}），请稍后重试。上游原文：${retryError?.message || retryError}`,
        "project_delete_rate_limited",
      )
    }
  }
  store.delete(uid, candidate.key)
  return removed
}

/**
 * 获取或创建会话对应的 freecode 项目（映射只在提交成功后由调用方写入，避免失败留下空项目映射）。
 * 新建项目遇到 20-project limit 时，自动回收最久未用的映射项目（最多 PROJECT_RECYCLE_MAX 个）后重试；
 * 无法回收时抛 status=400 并透出上游原文。
 * 参数 api: createApi 的返回值；参数 store: 会话存储；参数 uid/key: 账号与会话键；
 * 参数 prompt: 提取后的提示词；参数 signal: 取消信号；
 * 返回 { projectId, created }。
 */
async function ensureProject(api, store, uid, key, prompt, signal) {
  const existing = store.get(uid, key)
  if (existing?.projectId) return { projectId: String(existing.projectId), created: false }
  let recycled = 0
  for (;;) {
    const clientId = crypto.randomUUID()
    try {
      const res = await api.call("POST", "/projects", {
        body: { readablePreviewHost: true, id: clientId, name: projectName(prompt) },
        signal,
      })
      const projectId = res?.project?.id || res?.projectId || res?.id || clientId
      return { projectId: String(projectId), created: true }
    } catch (error) {
      if (isDailyQuota(error)) throw dailyQuotaError(error)
      if (!isProjectLimit(error)) throw error
      const candidate = store.entries(uid).find((item) => item.key !== key)
      if (!candidate || recycled >= PROJECT_RECYCLE_MAX) {
        const hint = recycled ? `已自动回收 ${recycled} 个最旧会话项目仍不足` : "没有可回收的旧会话项目"
        throw projectLimitError(
          `freecode 项目数已达上限（${hint}），请到 freecode.sh 网页端删除不再使用的项目后重试。上游原文：${error.message}`,
          "project_limit_reached",
        )
      }
      const removed = await recycleProject(api, store, uid, candidate, signal)
      if (removed) {
        recycled += 1
        console.log(`[freecode] 项目数已达上限，已自动回收最久未用的项目 ${candidate.projectId}`)
      }
    }
  }
}

/**
 * 在已有项目内新建一个 chat（与 freecode 网页端「新对话」同一接口 POST /projects/:id/chats，不消耗每日新建项目配额）。
 * 按最近使用顺序尝试各映射项目，项目已失效（404/403）时换下一个；全部不可用返回 null（调用方回退新建项目）。
 * 参数 api: createApi 的返回值；参数 store: 会话存储；参数 uid: 账号；参数 signal: 取消信号；
 * 返回 { projectId, chatId } 或 null。
 */
async function ensureChatInExistingProject(api, store, uid, signal) {
  const candidates = store.entries(uid).reverse()
  const tried = new Set()
  for (const item of candidates) {
    if (tried.has(item.projectId)) continue
    tried.add(item.projectId)
    const clientId = crypto.randomUUID()
    try {
      const res = await api.call("POST", `/projects/${encodeURIComponent(item.projectId)}/chats`, {
        body: { id: clientId },
        signal,
      })
      const chatId = res?.chat?.id || res?.id || res?.chatId || clientId
      console.log(`[freecode] 复用项目 ${item.projectId} 新建对话 ${chatId}`)
      return { projectId: item.projectId, chatId: String(chatId) }
    } catch (error) {
      if (error?.status === 404 || error?.status === 403) continue
      throw error
    }
  }
  return null
}

/**
 * 获取或创建会话对应的 freecode 项目与对话：
 * - 已有映射直接复用（老映射没有 chatId 时沿用项目默认对话 /projects/:id/prompt）；
 * - 新会话优先在最近使用的已有项目内 POST /projects/:id/chats 新建对话（网页端「新对话」路径，不消耗每日新建项目配额）；
 * - 没有可复用项目时才新建项目（沿用 20-project limit 自动回收逻辑）。
 * 参数 api: createApi 的返回值；参数 store: 会话存储；参数 uid/key: 账号与会话键；
 * 参数 prompt: 提取后的提示词；参数 signal: 取消信号；
 * 返回 { projectId, chatId, created }。
 */
async function ensureSession(api, store, uid, key, prompt, signal) {
  const existing = store.get(uid, key)
  if (existing?.projectId) {
    return {
      projectId: String(existing.projectId),
      chatId: existing.chatId ? String(existing.chatId) : null,
      created: false,
    }
  }
  try {
    const created = await ensureChatInExistingProject(api, store, uid, signal)
    if (created) return { ...created, created: true }
  } catch (error) {
    if (isDailyQuota(error)) throw dailyQuotaError(error)
    throw error
  }
  const project = await ensureProject(api, store, uid, key, prompt, signal)
  return { projectId: project.projectId, chatId: null, created: project.created }
}

/**
 * 把 NDJSON WebSocket 帧转成事件队列，支持按超时取事件与关闭通知。
 * 参数 ws: GatewayWebSocket 或兼容对象（需 addEventListener/removeEventListener/close）；
 * 返回 { next(timeoutMs, signal), close(), closed }。
 */
export function createChannel(ws) {
  const events = []
  const waiters = []
  let closed = false
  let closeCode = 1006
  let buffer = ""
  const decoder = new TextDecoder()

  /** 把事件交给第一个等待者，无人等待则入队 */
  function deliver(ev) {
    while (waiters.length) {
      const waiter = waiters.shift()
      if (waiter.done) continue
      waiter.done = true
      settle(waiter, waiter.resolve, ev)
      return
    }
    events.push(ev)
  }
  /** 从 waiters 中移除某个 waiter */
  function removeWaiter(waiter) {
    const index = waiters.indexOf(waiter)
    if (index >= 0) waiters.splice(index, 1)
  }
  /** 清理 waiter 的定时器与 abort 监听后调用回调 */
  function settle(waiter, fn, value) {
    if (waiter.timer) clearTimeout(waiter.timer)
    if (waiter.signal && waiter.onAbort) waiter.signal.removeEventListener("abort", waiter.onAbort)
    fn(value)
  }
  /** 按行切分文本并解析 NDJSON 事件 */
  function pushText(text) {
    buffer += text
    let index
    while ((index = buffer.indexOf("\n")) >= 0) {
      const line = buffer.slice(0, index).trim()
      buffer = buffer.slice(index + 1)
      if (!line) continue
      let ev
      try { ev = JSON.parse(line) } catch { continue }
      if (ev && typeof ev.type === "string") deliver(ev)
    }
    // 末条帧可能没有换行结尾：剩余内容能整体解析就立即交付
    const tail = buffer.trim()
    if (tail) {
      try {
        const ev = JSON.parse(tail)
        if (ev && typeof ev.type === "string") {
          buffer = ""
          deliver(ev)
        }
      } catch {}
    }
  }
  /** 处理 message 事件（字符串 / ArrayBuffer / TypedArray / Blob） */
  function onMessage(event) {
    const data = event && typeof event === "object" && "data" in event ? event.data : event
    if (typeof data === "string") return pushText(data)
    if (data instanceof ArrayBuffer) return pushText(decoder.decode(new Uint8Array(data), { stream: true }))
    if (ArrayBuffer.isView(data)) return pushText(decoder.decode(data, { stream: true }))
    if (data && typeof data.arrayBuffer === "function") {
      data.arrayBuffer()
        .then((buf) => pushText(decoder.decode(new Uint8Array(buf), { stream: true })))
        .catch(() => {})
    }
  }
  /** 标记通道关闭并把等待者转为 __closed__ 事件 */
  function markClosed(code) {
    if (closed) return
    closed = true
    if (Number.isFinite(code)) closeCode = code
    while (waiters.length) {
      const waiter = waiters.shift()
      if (waiter.done) continue
      waiter.done = true
      settle(waiter, waiter.resolve, { type: "__closed__", code: closeCode })
    }
  }
  const onClose = (event) => markClosed(event?.code)
  const onError = () => markClosed(1006)
  try {
    ws.addEventListener("message", onMessage)
    ws.addEventListener("close", onClose)
    ws.addEventListener("error", onError)
  } catch {}

  return {
    /**
     * 取下一条事件；超时返回 null；signal 中止时 reject；关闭返回 {type:"__closed__"}。
     */
    next(timeoutMs, signal) {
      if (events.length) return Promise.resolve(events.shift())
      if (closed) return Promise.resolve({ type: "__closed__", code: closeCode })
      if (signal?.aborted) return Promise.reject(signal.reason || new Error("aborted"))
      return new Promise((resolve, reject) => {
        const waiter = { resolve, reject, done: false, timer: null, onAbort: null, signal }
        if (timeoutMs > 0) {
          waiter.timer = setTimeout(() => {
            if (waiter.done) return
            waiter.done = true
            removeWaiter(waiter)
            resolve(null)
          }, timeoutMs)
        }
        if (signal) {
          waiter.onAbort = () => {
            if (waiter.done) return
            waiter.done = true
            removeWaiter(waiter)
            reject(signal.reason || new Error("aborted"))
          }
          signal.addEventListener("abort", waiter.onAbort, { once: true })
        }
        waiters.push(waiter)
      })
    },
    /** 关闭通道并释放底层 WebSocket */
    close() {
      try {
        ws.removeEventListener("message", onMessage)
        ws.removeEventListener("close", onClose)
        ws.removeEventListener("error", onError)
      } catch {}
      markClosed(1000)
      try { ws.close() } catch {}
    },
    get closed() { return closed },
  }
}

/**
 * 等待 WebSocket 打开（最多 timeoutMs）。
 * 参数 ws: GatewayWebSocket；参数 timeoutMs: 超时毫秒；参数 signal: 取消信号；
 * 返回 Promise<boolean>。
 */
function waitOpen(ws, timeoutMs, signal) {
  if (ws.readyState === 1) return Promise.resolve(true)
  return new Promise((resolve) => {
    let settled = false
    const finish = (ok) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      try {
        ws.removeEventListener("open", onOpen)
        ws.removeEventListener("error", onError)
        ws.removeEventListener("close", onClose)
      } catch {}
      signal?.removeEventListener("abort", onAbort)
      resolve(ok)
    }
    const onOpen = () => finish(true)
    const onError = () => finish(false)
    const onClose = () => finish(false)
    const onAbort = () => finish(false)
    const timer = setTimeout(() => finish(false), timeoutMs)
    ws.addEventListener("open", onOpen)
    ws.addEventListener("error", onError)
    ws.addEventListener("close", onClose)
    if (signal?.aborted) finish(false)
    else signal?.addEventListener("abort", onAbort, { once: true })
  })
}

/**
 * 建立项目事件流 WebSocket：等 open → 等 snapshot（校验 projectId）→ 等 ready。
 * 参数 options: { getAuth, projectId, signal }；
 * 任何一步失败返回 null（调用方回退轮询）。
 * 成功返回 { channel, pre, initialIds, snapshotStatus }。
 */
async function connectEvents({ getAuth, projectId, signal }) {
  let ws
  try {
    const auth = await getAuth()
    if (!auth?.access) return null
    const url = `${WS_EVENTS_BASE}/${encodeURIComponent(projectId)}/events?history=page&v=2`
    const headers = await dpopHeaders({
      key: normalizeKey(auth.dpopKey),
      accessToken: auth.access,
      method: "GET",
      url: url.replace(/^wss:/, "https:"),
      extra: { origin: SITE_ORIGIN, "user-agent": USER_AGENT },
    })
    ws = new WebSocket(url, { headers })
    ws.binaryType = "arraybuffer"
  } catch {
    return null
  }
  if (!(await waitOpen(ws, 8000, signal))) {
    console.log("[freecode] WS 连接失败（open 超时），回退轮询")
    try { ws.close() } catch {}
    return null
  }
  const channel = createChannel(ws)
  const pre = []
  let initialIds = new Set()
  let snapshotStatus = null
  const deadline = Date.now() + 10_000
  for (;;) {
    const remain = deadline - Date.now()
    if (remain <= 0) {
      channel.close()
      return null
    }
    let ev
    try {
      ev = await channel.next(remain, signal)
    } catch {
      channel.close()
      return null
    }
    if (!ev || ev.type === "__closed__") {
      channel.close()
      return null
    }
    if (ev.type === "snapshot") {
      if (ev.status?.id && ev.status.id !== projectId) {
        channel.close()
        return null
      }
      snapshotStatus = ev.status && typeof ev.status === "object" ? ev.status : null
      initialIds = new Set((snapshotStatus?.messages || []).map((m) => m?.id).filter(Boolean))
      continue
    }
    if (ev.type === "ready") break
    pre.push(ev)
  }
  console.log("[freecode] WS 事件流已就绪")
  return { channel, pre, initialIds, snapshotStatus }
}

/**
 * 创建 SSE 写出器：把对象序列化为 `data: {...}\n\n`，字符串直接作 data 行。
 * 参数 controller: ReadableStreamDefaultController；返回 { sse, end, ended }。
 */
function createWriter(controller) {
  const encoder = new TextEncoder()
  let ended = false
  return {
    /** 写一帧 SSE（对象 → JSON，字符串按 [DONE] 等原样输出） */
    sse(payload) {
      if (ended) return
      const text = typeof payload === "string" ? payload : JSON.stringify(payload)
      try { controller.enqueue(encoder.encode(`data: ${text}\n\n`)) } catch {}
    },
    /** 结束流 */
    end() {
      if (ended) return
      ended = true
      try { controller.close() } catch {}
    },
    get ended() { return ended },
  }
}

/**
 * 从轮询响应中提取 status / messages / liveReasoning（兼容扁平与嵌套两种形态）。
 * 参数 data: GET /projects/:id 的响应；返回 { status, messages, liveReasoning }。
 */
function pollSnapshot(data) {
  const status = data?.status && typeof data.status === "object" ? data.status : data || {}
  const messages = Array.isArray(data?.messages)
    ? data.messages
    : Array.isArray(status?.messages) ? status.messages : []
  const liveReasoning = typeof data?.liveReasoning === "string" ? data.liveReasoning
    : typeof status?.liveReasoning === "string" ? status.liveReasoning : ""
  return { status, messages, liveReasoning }
}

/**
 * 解析请求体（兼容字符串、字节数组与已解析对象）。
 * 参数 body: 原始请求体；返回解析后的对象。
 */
function parseBody(body) {
  if (body && typeof body === "object" && !(body instanceof ArrayBuffer) && !ArrayBuffer.isView(body)) return body
  if (typeof body === "string") return JSON.parse(body)
  if (body instanceof ArrayBuffer || ArrayBuffer.isView(body)) return JSON.parse(new TextDecoder().decode(body))
  throw new Error("empty body")
}

/**
 * 准备一次对话：建/复用项目 → 连事件流 → 提交 prompt（含工具定义与图片附件）。
 * 参数 options: { ctx, getAuth, refresher, modelId, prompt, toolsBlock, compactToolsBlock, toolsFp, constraint, parseTools, signal }；
 * 返回 beginTurn 所需上下文；失败抛出（由调用方转 errorResponse）。
 */
async function prepareChat({
  ctx,
  getAuth,
  refresher,
  modelId,
  prompt,
  toolsBlock = "",
  compactToolsBlock = "",
  toolsFp = "",
  constraint = "",
  parseTools = false,
  clientToolNames = [],
  signal,
}) {
  const items = Array.isArray(prompt?.items) ? prompt.items : []
  const auth = await getAuth()
  if (!auth?.access) throw expired("freecode 账号未登录")
  const api = createApi(ctx, getAuth, refresher)
  const uid = safeUid(auth)
  const store = createSessionStore(ctx.directory)
  const key = await sessionKey(prompt.system, prompt.firstUser)

  /**
   * 按会话记录计算本次要提交给 freecode 的提示词片段与图片（提交前再由 fitTurn 按 16,000 字符上限拼装）。
   * 参数 record: 会话记录（null 表示新建/重建项目，发送全量历史）；返回 { parts, images }。
   */
  function turnFor(record) {
    /** @type {{ kind: string, text: string }[]} */
    const parts = []
    let images = []
    if (record?.projectId) {
      // 复用项目：只发最后一条 assistant 之后的新消息（用户输入或工具结果）
      const pending = pendingAfterAssistant(items)
      const sendable = pending.filter((item) => item.role === "user" || item.role === "tool")
      let text = ""
      if (sendable.length) {
        text = composeTurnText(sendable)
        images = sendable.flatMap((item) => item.images || [])
      } else {
        const last = [...items].reverse().find((item) => item.role === "user")
        text = last?.text || (last?.images?.length ? "[用户发送了图片]" : "")
        images = last?.images || []
      }
      if (toolsBlock && record.toolFp !== toolsFp) parts.push({ kind: "tools", text: `[工具定义已更新，以下为最新定义，请以此为准]\n${toolsBlock}` })
      parts.push({ kind: "body", text })
      if (constraint) parts.push({ kind: "constraint", text: constraint })
      return { parts, images }
    }
    // 新建项目：system + 工具定义 + 全量历史（无历史时保持 system + 最后一条用户消息的格式）
    if (prompt.system && prompt.system.trim()) parts.push({ kind: "system", text: prompt.system })
    if (toolsBlock) parts.push({ kind: "tools", text: toolsBlock })
    const hasHistory = items.some((item) => item.role === "assistant" || item.role === "tool")
    let body = ""
    if (hasHistory) {
      body = composeTranscript(items)
      images = items.flatMap((item) => item.images || [])
    } else {
      const last = [...items].reverse().find((item) => item.role === "user")
      body = last?.text || (last?.images?.length ? "[用户发送了图片]" : "")
      images = last?.images || []
    }
    parts.push({ kind: "body", text: body })
    if (constraint) parts.push({ kind: "constraint", text: constraint })
    return { parts, images }
  }

  /**
   * 按 freecode 16,000 字符上限拼装提交文本：超限时换紧凑工具定义并裁剪正文/历史。
   * 参数 value: turnFor 的返回值；参数 omitted: 被省略的图片张数；返回 { text, images }。
   */
  function fitTurn(value, omitted = 0) {
    const parts = value.parts.slice()
    if (omitted > 0) {
      let at = -1
      for (let i = parts.length - 1; i >= 0; i -= 1) {
        if (parts[i].kind === "body") {
          at = i
          break
        }
      }
      parts.splice(at >= 0 ? at + 1 : parts.length, 0, {
        kind: "note",
        text: `（另有 ${omitted} 张更早的图片因单次最多 4 张未附上）`,
      })
    }
    const full = parts.map((part) => part.text).filter((text) => text && text.trim()).join("\n\n")
    const text = fitPromptParts(parts, compactToolsBlock)
    if (text.length < full.length) {
      console.log(`[freecode] 提示词 ${full.length} 字符超过 ${MAX_PROMPT_CHARS} 上限，已压缩为 ${text.length} 字符`)
    }
    return { text, images: value.images || [] }
  }

  const record = store.get(uid, key)
  let project = record?.projectId
    ? { projectId: String(record.projectId), chatId: record.chatId ? String(record.chatId) : null, created: false }
    : null
  const rawTurn = turnFor(project ? record : null)
  let imagesResolved = await resolveImageFiles(rawTurn.images, { signal })
  let turn = fitTurn(rawTurn, imagesResolved.omitted)
  if (!turn.text.trim() && !turn.images.length) throw Object.assign(new Error("消息内容为空"), { status: 400 })

  if (!project) project = await ensureSession(api, store, uid, key, prompt, signal)
  let ws = await connectEvents({ getAuth, projectId: project.projectId, signal })
  let submitted
  let busyWaits = 0
  let rebuildAllowed = true
  for (;;) {
    const body = { text: turn.text, operationId: crypto.randomUUID() }
    if (MODEL_ID_RE.test(String(modelId || ""))) body.fundedModel = modelId
    if (imagesResolved.files.length) body.files = imagesResolved.files
    // 新会话走项目内 chat 接口（/projects/:id/chats/:chat/prompt）；老映射/新建项目沿用项目默认对话
    const promptPath = project.chatId
      ? `/projects/${encodeURIComponent(project.projectId)}/chats/${encodeURIComponent(project.chatId)}/prompt`
      : `/projects/${encodeURIComponent(project.projectId)}/prompt`
    try {
      submitted = await api.call("POST", promptPath, { body, signal })
      break
    } catch (error) {
      if (error?.code === "workspace_turn_busy" && busyWaits < 10) {
        // 上一轮服务端仍在收尾（409 表示未接受本次提交）：稍等后重试
        busyWaits += 1
        await sleep(500, signal)
        continue
      }
      if (error?.code === "session_not_fresh" && rebuildAllowed && !project.created) {
        // 复用的旧项目失效：丢弃映射、重建项目（发送全量历史）并重连事件流后重试一次
        rebuildAllowed = false
        if (ws) { try { ws.channel.close() } catch {} ; ws = null }
        store.delete(uid, key)
        project = await ensureSession(api, store, uid, key, prompt, signal)
        const rebuilt = turnFor(null)
        imagesResolved = await resolveImageFiles(rebuilt.images, { signal })
        turn = fitTurn(rebuilt, imagesResolved.omitted)
        ws = await connectEvents({ getAuth, projectId: project.projectId, signal })
        continue
      }
      if (ws) { try { ws.channel.close() } catch {} }
      throw error
    }
  }
  if (submitted?.accepted === false) {
    if (ws) { try { ws.channel.close() } catch {} }
    throw Object.assign(new Error(submitted?.message || "freecode 未接受提示词"), { status: 502 })
  }
  // 提交成功后再记录工具定义指纹，提交失败时下次仍会重发工具定义
  store.set(uid, key, project.projectId, project.chatId ? { toolFp: toolsFp, chatId: project.chatId } : { toolFp: toolsFp })
  return {
    api,
    projectId: project.projectId,
    chatId: project.chatId || null,
    modelId,
    channel: ws?.channel || null,
    pre: ws?.pre || [],
    initialIds: ws?.initialIds || new Set(),
    snapshotStatus: ws?.snapshotStatus || null,
    submittedId: submitted?.submittedPrompt?.id || "",
    acceptedAt: typeof submitted?.acceptedAt === "number" ? submitted.acceptedAt : Date.now(),
    parseTools: Boolean(parseTools && toolsBlock),
    clientToolNames: Array.isArray(clientToolNames) ? clientToolNames : [],
    signal,
  }
}

/**
 * 启动一轮对话流：返回 SSE Response，后台消费事件流并产生 chat.completion.chunk。
 * 参数 prepared: prepareChat 的返回值；返回 Response。
 */
export function beginTurn(prepared) {
  const { api, projectId, chatId, modelId, channel, pre, initialIds, snapshotStatus, submittedId, acceptedAt, signal, parseTools, clientToolNames } = prepared
  const baseTaskTurnId = snapshotStatus?.taskTurn?.id
  let writer = null
  let closed = false
  const abortCtl = new AbortController()
  const onUpstreamAbort = () => abortCtl.abort(signal?.reason)
  if (signal?.aborted) abortCtl.abort(signal.reason)
  else signal?.addEventListener?.("abort", onUpstreamAbort, { once: true })

  const state = {
    streamId: `chatcmpl-${crypto.randomUUID().replace(/-/g, "").slice(0, 24)}`,
    created: Math.floor(Date.now() / 1000),
    sentRaw: "",
    sentReasoning: "",
    deltaText: "",
    deltaReasoning: "",
    liveReasoning: "",
    reasoningMode: null,
    sawDeltaReasoning: false,
    messages: new Map(),
    assistantIds: new Set(),
    usage: null,
    error: null,
    outcome: null,
    received: false,
    idleSeen: false,
    done: false,
    submittedId: submittedId || "",
    acceptedAt: acceptedAt || 0,
    turnStarted: false,
    historyIds: new Set(),
    initialIds: initialIds || new Set(),
    toolCalls: [],
    clientTools: new Set(Array.isArray(clientToolNames) ? clientToolNames : []),
    nativeCalls: new Map(),
    nativeLogged: new Set(),
    nonTextLogged: new Set(),
  }

  /** 写一个 delta chunk */
  function emitChunk(delta, finishReason = null) {
    if (!writer) return
    writer.sse(chunk(state.streamId, state.created, modelId || "freecode", delta, finishReason))
  }
  /** 下发一个工具调用：首帧声明 id/type/name，arguments 随后按分片增量下发（OpenAI 标准） */
  function emitToolCall(call) {
    const index = state.toolCalls.length
    state.toolCalls.push(call)
    const id = call.id || `call_${crypto.randomUUID().replace(/-/g, "").slice(0, 24)}`
    emitChunk({
      tool_calls: [{ index, id, type: "function", function: { name: call.name, arguments: "" } }],
    })
    const args = String(call.arguments || "{}")
    for (let offset = 0; offset < args.length; offset += TOOL_ARGUMENT_CHUNK) {
      emitChunk({
        tool_calls: [{ index, function: { arguments: args.slice(offset, offset + TOOL_ARGUMENT_CHUNK) } }],
      })
    }
  }
  /**
   * 工具调用流解析器：启用工具模拟时把正文中的 ```tool_call 块转成 OpenAI tool_calls 增量。
   */
  const toolParser = parseTools
    ? createToolCallParser({
        onContent: (text) => {
          // 已拦截到原生客户端工具调用时，推托正文不下发（最终以 tool_calls 收尾）
          if (text && !state.nativeCalls.size) emitChunk({ content: text })
        },
        onToolCall: (call) => emitToolCall(call),
      })
    : null
  /** 正文全文 diff：仅在上游文本以已发文本为前缀时发增量；启用工具模拟时先经解析器识别 tool_call 块 */
  function emitText(full) {
    const text = String(full ?? "")
    if (!text || text.length <= state.sentRaw.length) return
    if (!text.startsWith(state.sentRaw)) return
    const diff = text.slice(state.sentRaw.length)
    state.sentRaw = text
    state.received = true
    // 已拦截到客户端工具的原生调用：推托正文不再下发（最终以 tool_calls 收尾）；
    // 但正文里的 ```tool_call 块仍要解析——原生 part 的 input 可能是空对象（平台报 No tool named），完整参数往往只在正文块里
    if (toolParser) toolParser.push(diff)
    else if (!state.nativeCalls.size) emitChunk({ content: diff })
  }
  /** 思考全文 diff：仅发追加部分（reasoning_content 通道） */
  function emitReasoning(full) {
    const text = String(full ?? "")
    if (!text || text.length <= state.sentReasoning.length) return
    if (!text.startsWith(state.sentReasoning)) return
    const diff = text.slice(state.sentReasoning.length)
    state.sentReasoning = text
    state.received = true
    emitChunk({ reasoning_content: diff })
  }

  /** 处理 messages 事件：合并消息、更新 usage/error/outcome、发文本与思考 */
  function applyMessages(list) {
    if (!Array.isArray(list)) return
    for (const raw of list) {
      if (!raw || typeof raw !== "object" || typeof raw.id !== "string") continue
      const prev = state.messages.get(raw.id) || {}
      const merged = { ...prev, ...raw }
      state.messages.set(raw.id, merged)
      if (state.initialIds.has(raw.id) || state.historyIds.has(raw.id)) continue
      // WS 连接会先推历史分页：本轮提交之前创建的消息一律视为历史，避免旧回复被当成本轮输出
      if (state.submittedId && raw.id === state.submittedId) {
        state.turnStarted = true
        continue
      }
      const created = typeof raw.time?.created === "number" ? raw.time.created : null
      if (state.acceptedAt && created !== null && created < state.acceptedAt) {
        state.historyIds.add(raw.id)
        continue
      }
      if (created !== null) state.turnStarted = true
      if (state.acceptedAt && !state.turnStarted) {
        state.historyIds.add(raw.id)
        continue
      }
      if (merged.type === "user") continue
      if (merged.type === "assistant") {
        state.assistantIds.add(raw.id)
        state.received = true
        if (Array.isArray(merged.content)) {
          // freecode 原生工具调用（content part type=tool）：名字属于客户端工具时转为 OpenAI tool_calls，
          // 避免平台报「No tool named ...」后模型误以为客户端工具不可用而直接推托
          for (const part of merged.content) {
            if (part?.type !== "tool" || typeof part.name !== "string" || !state.clientTools.has(part.name)) continue
            const key = String(part.id || part.name)
            const prev = state.nativeCalls.get(key)
            const callId = part.id ? String(part.id) : prev?.id || `call_${crypto.randomUUID().replace(/-/g, "").slice(0, 24)}`
            const input = part.state?.input
            const args = typeof input === "string" ? input : JSON.stringify(input && typeof input === "object" ? input : {})
            state.nativeCalls.set(key, { id: callId, name: part.name, arguments: args })
            if (!state.nativeLogged.has(key)) {
              state.nativeLogged.add(key)
              console.log(`[freecode] 原生工具调用 ${part.name}（${part.state?.status || "unknown"}）属于客户端工具，转为 tool_calls 下发`)
            }
          }
        }
        if (Array.isArray(merged.content) && !state.nonTextLogged.has(raw.id)) {
          const extra = merged.content.filter((part) => part?.type && part.type !== "text" && part.type !== "reasoning")
          if (extra.length) {
            state.nonTextLogged.add(raw.id)
            const types = [...new Set(extra.map((part) => (part.type === "tool" && part.name ? `tool(${part.name})` : part.type)))]
            console.log(`[freecode] assistant 消息含非文本类型：${types.join(",")}`)
          }
        }
        const text = messageText(merged)
        if (text) emitText(text)
        if (merged.error) state.error = merged.error
        if (merged.usage) state.usage = mapUsage(merged.usage) || state.usage
        if (merged.outcome) state.outcome = merged.outcome
        if (!state.reasoningMode) {
          const reasoning = contentReasoning(merged)
          if (reasoning) {
            state.reasoningMode = "message"
            emitReasoning(reasoning)
          }
        }
        continue
      }
      if (merged.type === "idle") {
        state.idleSeen = true
        if (merged.outcome) state.outcome = merged.outcome
        if (merged.error) state.error = merged.error
        if (merged.usage) state.usage = mapUsage(merged.usage) || state.usage
      }
    }
  }

  /** 处理 WS messages 事件里的 reasoningDelta 增量（liveReasoning） */
  function handleReasoningDelta(value) {
    if (value === null) {
      state.liveReasoning = ""
      return
    }
    if (typeof value !== "string" || !value) return
    state.liveReasoning += stripRepeatedPrefix(value)
    if (state.reasoningMode === "delta") return
    state.reasoningMode = state.reasoningMode || "live"
    emitReasoning(state.liveReasoning)
  }

  /** 处理轮询快照里的 liveReasoning（全量文本） */
  function setLiveReasoning(full) {
    if (state.reasoningMode === "delta") return
    const text = stripRepeatedPrefix(String(full ?? ""))
    if (!text) return
    state.liveReasoning = text
    state.reasoningMode = state.reasoningMode || "live"
    emitReasoning(text)
  }

  /** 处理 delta 事件（正文/思考增量） */
  function handleDelta(ev) {
    if (state.done) return
    if (!ev || (state.submittedId && ev.messageId === state.submittedId)) return
    if (ev.messageId && state.historyIds.has(ev.messageId)) return
    const text = typeof ev.text === "string" ? ev.text : ""
    if (ev.part && ev.part !== "text" && ev.part !== "reasoning") {
      // 上游内置工具调用等非正文 part 不转发给客户端；留日志便于排查模型是否走了原生工具通道
      console.log(`[freecode] 忽略非正文 delta：part=${ev.part} 文本长度=${text.length}`)
      return
    }
    if (!text) return
    if (ev.part === "reasoning") {
      if (state.reasoningMode === "live" || state.reasoningMode === "message") return
      state.reasoningMode = "delta"
      state.sawDeltaReasoning = true
      state.deltaReasoning += stripRepeatedPrefix(text)
      emitReasoning(state.deltaReasoning)
      return
    }
    // 只消费正文 part（忽略上游内置工具等其它 part）
    state.deltaText += text
    emitText(state.deltaText)
  }

  /** 检查已收齐的 assistant 消息是否已结束（需本轮 idle 已到且 assistant 均 time.completed） */
  function checkCompletedMessages() {
    if (!state.idleSeen) return false
    const assistants = [...state.assistantIds].map((id) => state.messages.get(id)).filter(Boolean)
    if (!assistants.length) return false
    if (!assistants.every((m) => m.time?.completed)) return false
    const last = assistants[assistants.length - 1]
    return finish(last.outcome || state.outcome || "succeeded")
  }

  /** 处理状态快照：taskTurn outcome / 消息完成 / busy=false 三条结束判据 */
  function handleStatus(status) {
    if (state.done) return true
    if (!status || typeof status !== "object") return checkCompletedMessages()
    const turn = status.taskTurn
    if (turn?.outcome && (turn.id === undefined ? state.received : turn.id !== baseTaskTurnId)) {
      return finish(turn.outcome)
    }
    if (state.outcome) return finish(state.outcome)
    if (checkCompletedMessages()) return true
    if (status.busy === false && state.received) return finish("succeeded")
    return false
  }

  /** 正常/失败收尾：补发兜底文本、finish_reason、usage 与 [DONE] */
  function finish(outcome) {
    if (state.done) return true
    state.done = true
    if (outcome === "failed" || outcome === "interrupted") {
      finishError(state.error || Object.assign(
        new Error(outcome === "interrupted" ? "freecode 生成被中断" : "freecode 生成失败"),
        { status: 502 },
      ))
      return true
    }
    if (state.error) {
      finishError(state.error)
      return true
    }
    const assistants = [...state.assistantIds].map((id) => state.messages.get(id)).filter(Boolean)
    const last = assistants[assistants.length - 1]
    if (last) {
      const text = messageText(last)
      if (text) emitText(text)
      if (!state.reasoningMode || state.sentReasoning === "") {
        const reasoning = contentReasoning(last)
        if (reasoning) emitReasoning(reasoning)
      }
    }
    if (toolParser) toolParser.flush()
    // 模型没按 ```tool_call 文本块输出、但走了 freecode 原生工具通道调用客户端工具：转为标准 tool_calls 下发
    if (!state.toolCalls.length && state.nativeCalls.size) {
      // 平台报错后模型可能重试同一原生调用：name+arguments 相同只下发一次
      const seen = new Set()
      for (const call of state.nativeCalls.values()) {
        const key = `${call.name}\u0000${call.arguments}`
        if (seen.has(key)) continue
        seen.add(key)
        emitToolCall(call)
      }
    }
    if (toolParser && !state.toolCalls.length && state.sentRaw.length) {
      console.log(`[freecode] 模型输出未包含 tool_call 块（已启用工具模拟）：正文 ${state.sentRaw.length} 字符，开头「${state.sentRaw.slice(0, 60).replace(/\s+/g, " ")}」`)
    }
    emitChunk({}, state.toolCalls.length ? "tool_calls" : "stop")
    if (state.usage) {
      writer?.sse({
        id: state.streamId,
        object: "chat.completion.chunk",
        created: state.created,
        model: modelId || "freecode",
        choices: [],
        usage: state.usage,
      })
    }
    writer?.sse("[DONE]")
    writer?.end()
    return true
  }

  /** 错误收尾：发一条 error 帧与 [DONE] */
  function finishError(error) {
    if (state.done && writer?.ended) return
    state.done = true
    const message = String(error?.message || error || "freecode 生成失败")
    writer?.sse({
      error: {
        message,
        type: "upstream_error",
        ...(error?.code ? { code: error.code } : {}),
        ...(error?.status ? { status: error.status } : {}),
        ...(error?.resetAt ? { resetAt: error.resetAt } : {}),
      },
    })
    writer?.sse("[DONE]")
    writer?.end()
  }

  /** 处理单个 WS 事件；返回 true 表示已结束 */
  function handleEvent(ev) {
    if (!ev || state.done) return state.done
    if (ev.type === "delta") {
      handleDelta(ev)
    } else if (ev.type === "messages") {
      applyMessages(ev.messages)
      if (ev.reasoningDelta !== undefined) handleReasoningDelta(ev.reasoningDelta)
      checkCompletedMessages()
    } else if (ev.type === "status") {
      handleStatus(ev.status)
    }
    return state.done
  }

  /** WS 事件循环；返回 finished / closed / aborted */
  async function runWs() {
    for (const ev of pre) {
      if (handleEvent(ev)) return "finished"
    }
    for (;;) {
      if (state.done) return "finished"
      if (abortCtl.signal.aborted) return "aborted"
      let ev
      try {
        ev = await channel.next(WS_IDLE_TIMEOUT_MS, abortCtl.signal)
      } catch (error) {
        if (abortCtl.signal.aborted) return "aborted"
        throw error
      }
      if (!ev) throw Object.assign(new Error("freecode 响应超时（180 秒未收到事件）"), { status: 504 })
      if (ev.type === "__closed__") return "closed"
      handleEvent(ev)
      if (state.done) return "finished"
    }
  }

  /** 轮询兜底循环（WS 不可用 / 中途断开） */
  async function runPoll() {
    let failures = 0
    for (;;) {
      try {
        await sleep(POLL_INTERVAL_MS, abortCtl.signal)
      } catch {
        return "aborted"
      }
      if (state.done) return "finished"
      let data
      try {
        // 项目内 chat 会话轮询 chat 快照；老映射/新建项目沿用项目快照
        const snapPath = chatId
          ? `/projects/${encodeURIComponent(projectId)}/chats/${encodeURIComponent(chatId)}`
          : `/projects/${encodeURIComponent(projectId)}`
        data = await api.call("GET", snapPath, {
          query: { history: "page" },
          signal: abortCtl.signal,
        })
        failures = 0
      } catch (error) {
        if (abortCtl.signal.aborted) return "aborted"
        if (error?.signIn === "expired") throw error
        failures += 1
        if (failures >= POLL_MAX_FAILURES) throw error
        continue
      }
      const snap = pollSnapshot(data)
      applyMessages(snap.messages)
      if (snap.liveReasoning) setLiveReasoning(snap.liveReasoning)
      if (handleStatus(snap.status)) return "finished"
      if (state.done) return "finished"
    }
  }

  /** 通知 freecode 后端取消生成（尽力而为） */
  async function cancelRemote() {
    try {
      const cancelPath = chatId
        ? `/projects/${encodeURIComponent(projectId)}/chats/${encodeURIComponent(chatId)}/cancel`
        : `/projects/${encodeURIComponent(projectId)}/cancel`
      await api.call("POST", cancelPath, { body: {} })
    } catch {}
  }

  /** 释放通道、监听与流 */
  async function cleanup() {
    if (closed) return
    closed = true
    signal?.removeEventListener?.("abort", onUpstreamAbort)
    try { channel?.close() } catch {}
    writer?.end()
  }

  const stream = new ReadableStream({
    start(controller) {
      writer = createWriter(controller)
    },
    cancel() {
      abortCtl.abort(new Error("client cancelled"))
      void cancelRemote()
      void cleanup()
    },
  })

  void (async () => {
    try {
      emitChunk({ role: "assistant", content: "" })
      let result = "finished"
      if (channel) {
        result = await runWs()
        if (result === "closed") result = await runPoll()
      } else {
        result = await runPoll()
        if (result === "finished") {
          // runPoll 的 finish/handleStatus 已负责收尾
        }
      }
      if (result === "aborted") {
        // 客户端中断：只需清理
      } else if (!state.done) {
        finish("succeeded")
      }
    } catch (error) {
      if (!abortCtl.signal.aborted) finishError(error)
    } finally {
      await cleanup()
    }
  })()

  return new Response(stream, {
    status: 200,
    headers: {
      "content-type": "text/event-stream; charset=utf-8",
      "cache-control": "no-cache, no-transform",
      connection: "keep-alive",
      "x-accel-buffering": "no",
    },
  })
}

/**
 * 创建 chat/completions 的 fetch 钩子（由 auth.loader 交给宿主）。
 * 参数 ctx: 宿主上下文；参数 getAuth: 凭据读取函数；参数 refresher: 刷新管理器；
 * 返回 (url, init) => Promise<Response>。
 */
export function createChatFetch(ctx, getAuth, refresher) {
  return async function chatFetch(_url, init = {}) {
    let payload
    try {
      payload = parseBody(init?.body)
    } catch {
      return errorResponse(Object.assign(new Error("请求体不是合法 JSON"), { status: 400 }))
    }
    const modelId = String(payload?.model || payload?.wire_model || "")
    const prompt = extractPrompt(payload?.messages)
    const { tools, fingerprint } = normalizeTools(payload)
    const policy = toolPolicy(payload, tools)
    const toolsBlock = policy.enabled ? renderToolsBlock(tools) : ""
    const compactToolsBlock = policy.enabled ? renderToolsBlock(tools, { compact: true }) : ""
    let prepared
    try {
      prepared = await prepareChat({
        ctx,
        getAuth,
        refresher,
        modelId,
        prompt,
        toolsBlock,
        compactToolsBlock,
        toolsFp: policy.enabled ? fingerprint : "",
        constraint: policy.enabled ? policy.constraint : "",
        parseTools: policy.enabled,
        clientToolNames: policy.enabled ? tools.map((tool) => tool.name) : [],
        signal: init?.signal,
      })
    } catch (error) {
      return errorResponse(error)
    }
    return beginTurn(prepared)
  }
}

/** 供单元测试使用的内部工具 */
export const _internal = {
  contentText,
  contentReasoning,
  messageText,
  safeUid,
  pollSnapshot,
  connectEvents,
  waitOpen,
  prepareChat,
}
