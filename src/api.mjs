/**
 * FreeCode workspace REST 调用层：DPoP 头、401 自动刷新（单飞 + 写回宿主）与错误规整。
 * 创建者：zhenghq
 */
import { PROVIDER, USER_AGENT, WORKSPACE_BASE } from "./constants.mjs"
import { dpopHeaders, normalizeKey } from "./dpop.mjs"
import { completeAuth, expired, refreshAccessToken } from "./oauth.mjs"

/**
 * 把 freecode 错误响应体规整为 Error（带 status/code/resetAt/signIn）。
 * 参数 status: HTTP 状态码；参数 data: 解析后的 JSON（可空）；参数 text: 原始响应文本；
 * 返回 Error 对象。
 */
export function apiError(status, data, text) {
  const errObj = data && typeof data === "object" && !Array.isArray(data) ? data : null
  const code = errObj?.code
    || errObj?.error?.code
    || (typeof errObj?.error === "string" ? errObj.error : undefined)
  const message = errObj?.message
    || errObj?.error?.message
    || (typeof errObj?.error === "string" ? errObj.error : undefined)
    || (typeof data === "string" && data ? data.slice(0, 200) : undefined)
    || (text ? text.slice(0, 200) : undefined)
    || `freecode HTTP ${status}`
  const error = new Error(message)
  error.status = status
  if (code) error.code = code
  const retryAfter = Number(errObj?.retry_after_seconds)
  if (Number.isFinite(retryAfter) && retryAfter > 0) error.resetAt = Date.now() + retryAfter * 1000
  // 前端错误（如 project_delete_rate_limited）用 retryAfterMs 表示毫秒级重试等待
  const retryAfterMs = Number(errObj?.retryAfterMs ?? errObj?.retry_after_ms)
  if (Number.isFinite(retryAfterMs) && retryAfterMs > 0) error.resetAt = Date.now() + retryAfterMs
  const resetsAt = errObj?.resetsAt ?? errObj?.resets_at
  if (resetsAt !== undefined && resetsAt !== null) {
    const at = typeof resetsAt === "number" ? (resetsAt < 1e11 ? resetsAt * 1000 : resetsAt) : Date.parse(resetsAt)
    if (Number.isFinite(at)) error.resetAt = at
  }
  if (status === 401 || code === "SIGN_IN_REQUIRED" || code === "device_revoked") error.signIn = "expired"
  if (errObj?.blocker) error.blocker = errObj.blocker
  return error
}

/**
 * 创建令牌刷新管理器：所有刷新（宿主钩子与 401 重试）共享同一把单飞锁。
 * refresh_token 一次性轮转，并发/replay 会吊销整个令牌族，因此必须串行。
 * 参数 ctx: 插件 factory 收到的宿主上下文（用 ctx.client.auth.{get,set} 读写凭据）；
 * 返回 { refresh(current, { writeBack }), getStored() }。
 */
export function createRefreshManager(ctx) {
  let inflight = null

  /** 读取宿主中已存档的最新凭据（不可用时返回 null） */
  async function getStored() {
    try {
      const res = await ctx?.client?.auth?.get?.({ path: { id: PROVIDER } })
      return res?.data || null
    } catch {
      return null
    }
  }

  /**
   * 执行一次刷新；并发调用复用同一个 Promise。
   * 参数 current: 触发方手里的旧凭据；
   * 参数 options.writeBack: 是否把新凭据写回宿主（宿主自身发起的 refresh 钩子由宿主写回，传 false）；
   * 返回刷新后的凭据对象。
   */
  async function refresh(current, { writeBack = true } = {}) {
    if (inflight) return inflight
    inflight = (async () => {
      const latest = await getStored()
      const base = latest?.access && latest?.refresh ? latest : current
      // 触发方拿着旧 access 到达，但别的请求/宿主已经刷过 → 直接用最新的
      if (
        current?.access
        && base?.access
        && base.access !== current.access
        && Number(base.expires) > Date.now() + 30_000
      ) {
        return base
      }
      if (!base?.refresh) throw expired("缺少 refresh_token，请重新登录 freecode")
      const token = await refreshAccessToken({ refreshToken: base.refresh, dpopKey: normalizeKey(base.dpopKey) })
      const updated = completeAuth(token, base.dpopKey, base)
      console.log(`[freecode] 令牌刷新成功，新到期 ${new Date(updated.expires).toISOString()}`)
      if (writeBack) {
        try {
          await ctx?.client?.auth?.set?.({
            path: { id: PROVIDER },
            body: { ...updated, type: "oauth", agent2apiSignIn: "renewed" },
          })
        } catch {
          // 写回失败不阻断本次请求，但下次 401 会再触发刷新（宿主可能已写回）
        }
      }
      return updated
    })()
    try {
      return await inflight
    } finally {
      inflight = null
    }
  }

  return { refresh, getStored }
}

/**
 * 创建 workspace API 客户端。
 * 参数 ctx: 宿主上下文；参数 getAuth: 读取当前凭据的函数；参数 refresher: createRefreshManager 的返回值；
 * 返回 { call, getAuth }。
 */
export function createApi(ctx, getAuth, refresher) {
  /**
   * 发起一次带 DPoP 的 workspace 请求；401 时刷新一次并重试。
   * 参数 method: HTTP 方法；参数 path: 相对 WORKSPACE_BASE 的路径（以 / 开头）；
   * 参数 options: { query, body, signal, retry, auth }；
   * 返回解析后的 JSON（空响应返回 null）；非 2xx 抛 apiError。
   */
  async function call(method, path, { query, body, signal, retry = true, auth: given } = {}) {
    const auth = given || (await getAuth())
    if (!auth?.access) throw expired("freecode 账号未登录")
    const url = new URL(WORKSPACE_BASE + path)
    if (query) {
      for (const [key, value] of Object.entries(query)) {
        if (value !== undefined && value !== null) url.searchParams.set(key, String(value))
      }
    }
    const headers = await dpopHeaders({
      key: normalizeKey(auth.dpopKey),
      accessToken: auth.access,
      method,
      url: url.href,
      extra: {
        accept: "application/json",
        "user-agent": USER_AGENT,
        ...(body !== undefined ? { "content-type": "application/json" } : {}),
      },
    })
    let res
    try {
      res = await fetch(url.href, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal,
      })
    } catch (error) {
      if (signal?.aborted) throw error
      throw Object.assign(new Error(`连接 freecode 失败：${error?.message || error}`), { status: 502 })
    }
    if (res.status === 401 && retry) {
      // 丢弃响应体，刷新后重试一次
      try { await res.text() } catch {}
      const fresh = await refresher.refresh(auth, { writeBack: true })
      return call(method, path, { query, body, signal, retry: false, auth: fresh })
    }
    const text = await res.text()
    let data = null
    if (text) {
      try { data = JSON.parse(text) } catch { data = null }
    }
    if (!res.ok) throw apiError(res.status, data, text)
    return data
  }

  return { call, getAuth }
}
