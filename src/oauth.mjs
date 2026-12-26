/**
 * FreeCode OAuth 设备码登录与令牌刷新（DPoP 绑定）。
 * 创建者：zhenghq
 */
import {
  AUTH_ORIGIN,
  CLIENT_ID,
  RESOURCE,
  USER_AGENT,
  WORKSPACE_BASE,
} from "./constants.mjs"
import { dpopHeaders, dpopProof, normalizeKey } from "./dpop.mjs"

const DEVICE_CODE_URL = `${AUTH_ORIGIN}/api/auth/device/code`
const TOKEN_URL = `${AUTH_ORIGIN}/api/auth/oauth2/token`
const DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"

/**
 * 可被 AbortSignal 打断的延时。
 * 参数 ms: 毫秒数；参数 signal: 可选取消信号；
 * 返回 Promise，被取消时以 abort 原因 reject。
 */
export function sleep(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(signal.reason || new Error("aborted"))
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort)
      resolve()
    }, ms)
    const onAbort = () => {
      clearTimeout(timer)
      reject(signal.reason || new Error("aborted"))
    }
    signal?.addEventListener("abort", onAbort, { once: true })
  })
}

/**
 * 构造带 signIn:"expired" 标记的错误，宿主据此把账号标为需要重新登录。
 * 参数 message: 错误文案；返回 Error 对象。
 */
export function expired(message) {
  return Object.assign(new Error(message || "freecode 登录已失效，请重新登录"), { signIn: "expired" })
}

/**
 * 读取 JSON 响应体，解析失败返回 null。
 * 参数 res: fetch Response；返回解析后的对象或 null。
 */
async function readJson(res) {
  const text = await res.text()
  if (!text) return null
  try { return JSON.parse(text) } catch { return null }
}

/**
 * 请求设备码（用户需在浏览器打开 verification_uri_complete 批准）。
 * 参数 signal: 可选取消信号；
 * 返回 { deviceCode, userCode, verificationUri, verificationUriComplete, expiresIn, interval }。
 */
export async function requestDeviceCode(signal) {
  const res = await fetch(DEVICE_CODE_URL, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json",
      "user-agent": USER_AGENT,
    },
    // offline_access 才会发放 refresh_token；freecode:inference 是 workspace 推理/项目接口所需 scope；
    // resource 绑定令牌 audience，未绑定的令牌调用 workspace 一律 401
    body: JSON.stringify({
      client_id: CLIENT_ID,
      scope: "openid profile email offline_access freecode:inference",
      resource: RESOURCE,
    }),
    signal,
  })
  const data = await readJson(res)
  if (!res.ok || !data?.device_code) {
    throw new Error(`请求设备码失败（HTTP ${res.status}）：${data?.message || data?.error || "未知错误"}`)
  }
  return {
    deviceCode: data.device_code,
    userCode: data.user_code || "",
    verificationUri: data.verification_uri || "https://freecode.sh/activate",
    verificationUriComplete: data.verification_uri_complete || data.verification_uri || "",
    expiresIn: Number(data.expires_in) || 900,
    interval: Number(data.interval) || 5,
  }
}

/**
 * 轮询令牌端点直到用户在浏览器批准（或拒绝/过期/超时）。
 * 参数 options: { deviceCode, dpopKey, interval, expiresIn, signal }；
 * 返回令牌响应 JSON（access_token/refresh_token/expires_at/expires_in/token_type/scope）。
 */
export async function pollDeviceToken({ deviceCode, dpopKey, interval = 5, expiresIn = 900, signal } = {}) {
  const key = normalizeKey(dpopKey)
  const deadline = Date.now() + Math.min((Number(expiresIn) || 900) * 1000, 9 * 60_000)
  let wait = Math.max(1, Number(interval) || 5)
  let netErrors = 0
  for (;;) {
    if (Date.now() > deadline) throw expired("设备码登录超时，请重新发起登录")
    if (signal?.aborted) throw signal.reason || new Error("aborted")
    const body = new URLSearchParams({
      grant_type: DEVICE_GRANT,
      device_code: String(deviceCode),
      client_id: CLIENT_ID,
    })
    const headers = {
      "content-type": "application/x-www-form-urlencoded",
      accept: "application/json",
      "user-agent": USER_AGENT,
      dpop: await dpopProof(key, { method: "POST", url: TOKEN_URL }),
    }
    let res
    try {
      res = await fetch(TOKEN_URL, { method: "POST", headers, body: body.toString(), signal })
      netErrors = 0
    } catch (error) {
      if (signal?.aborted) throw error
      netErrors += 1
      if (netErrors > 3) throw new Error(`轮询令牌失败：${error?.message || error}`)
      await sleep(wait * 1000, signal)
      continue
    }
    const data = await readJson(res)
    if (res.ok && data?.access_token) {
      console.log(`[freecode] 设备码令牌已获取（scope=${data.scope}）`)
      return data
    }
    const err = data?.error || (typeof data === "string" ? data : "")
    if (err === "authorization_pending") {
      await sleep(wait * 1000, signal)
      continue
    }
    if (err === "slow_down") {
      wait += 5
      await sleep(wait * 1000, signal)
      continue
    }
    if (err === "expired_token") throw expired("设备码已过期，请重新发起登录")
    if (err === "access_denied") throw new Error("已在浏览器中拒绝授权")
    throw new Error(`设备码登录失败（HTTP ${res.status}）：${data?.error_description || data?.message || err || "未知错误"}`)
  }
}

/**
 * 用 refresh_token 换新令牌（一次性轮转，必须配合同一 DPoP 密钥）。
 * 参数 options: { refreshToken, dpopKey, signal }；
 * 返回令牌响应 JSON；invalid_grant 等以 signIn:"expired" 抛出。
 */
export async function refreshAccessToken({ refreshToken, dpopKey, signal } = {}) {
  if (!refreshToken) throw expired("缺少 refresh_token，请重新登录 freecode")
  const key = normalizeKey(dpopKey)
  if (!key) throw expired("缺少 DPoP 密钥，请重新登录 freecode")
  const body = new URLSearchParams({
    grant_type: "refresh_token",
    refresh_token: String(refreshToken),
    client_id: CLIENT_ID,
  })
  const headers = {
    "content-type": "application/x-www-form-urlencoded",
    accept: "application/json",
    "user-agent": USER_AGENT,
    dpop: await dpopProof(key, { method: "POST", url: TOKEN_URL }),
  }
  const res = await fetch(TOKEN_URL, { method: "POST", headers, body: body.toString(), signal })
  const data = await readJson(res)
  if (res.ok && data?.access_token) return data
  const err = data?.error || ""
  if (res.status === 400 || res.status === 401) {
    if (err === "invalid_grant" || err === "invalid_token" || err === "unauthorized_client") {
      throw expired("freecode 登录已失效，请重新登录")
    }
  }
  throw Object.assign(new Error(`刷新 freecode 令牌失败（HTTP ${res.status}）：${data?.error_description || data?.message || err || "未知错误"}`), { status: res.status })
}

/**
 * 把令牌响应规整为宿主可存档的 oauth 凭据（保留自定义字段 dpopKey/uid 等）。
 * 参数 token: 令牌端点响应；参数 dpopKey: 本次使用的 DPoP 密钥；
 * 参数 prev: 上一个凭据对象（合并 refresh/scope 等字段）；
 * 返回 { access, refresh, expires, tokenType, scope, dpopKey, ...prev 其余字段 }。
 */
export function completeAuth(token, dpopKey, prev = {}) {
  const now = Date.now()
  let expires = 0
  if (Number.isFinite(Number(token?.expires_at))) {
    const raw = Number(token.expires_at)
    expires = raw < 1e11 ? raw * 1000 : raw
  } else if (Number.isFinite(Number(token?.expires_in))) {
    expires = now + Number(token.expires_in) * 1000
  } else {
    expires = now + 3600_000
  }
  const key = normalizeKey(dpopKey) || normalizeKey(prev.dpopKey)
  return {
    ...prev,
    access: token.access_token,
    refresh: token.refresh_token || prev.refresh || "",
    expires,
    tokenType: token.token_type || prev.tokenType || "DPoP",
    scope: token.scope ?? prev.scope,
    dpopKey: key,
  }
}

/**
 * 拉取 workspace/bootstrap，返回当前用户信息。
 * 参数 auth: 含 access/dpopKey 的凭据；参数 options: { signal }；
 * 返回 bootstrap JSON（{ user, projects, ... }）。
 */
export async function fetchBootstrap(auth, { signal } = {}) {
  const url = `${WORKSPACE_BASE}/bootstrap`
  const headers = await dpopHeaders({
    key: normalizeKey(auth.dpopKey),
    accessToken: auth.access,
    method: "GET",
    url,
    extra: { accept: "application/json", "user-agent": USER_AGENT },
  })
  const res = await fetch(url, { method: "GET", headers, signal })
  const data = await readJson(res)
  if (!res.ok) {
    const error = new Error(`读取 freecode 用户信息失败（HTTP ${res.status}）：${data?.message || data?.error || "未知错误"}`)
    error.status = res.status
    if (res.status === 401 || data?.code === "SIGN_IN_REQUIRED" || data?.code === "device_revoked") error.signIn = "expired"
    throw error
  }
  return data
}

/**
 * 拉取 OAuth userinfo，返回当前用户资料（sub/name/email）。
 * 参数 auth: 含 access/dpopKey 的凭据；参数 options: { signal }；
 * 返回 userinfo JSON；失败抛带 status 的 Error。
 */
export async function fetchUserinfo(auth, { signal } = {}) {
  const url = `${AUTH_ORIGIN}/api/auth/oauth2/userinfo`
  const headers = await dpopHeaders({
    key: normalizeKey(auth.dpopKey),
    accessToken: auth.access,
    method: "GET",
    url,
    extra: { accept: "application/json", "user-agent": USER_AGENT },
  })
  const res = await fetch(url, { method: "GET", headers, signal })
  const data = await readJson(res)
  if (!res.ok) {
    const error = new Error(`读取 freecode userinfo 失败（HTTP ${res.status}）：${data?.message || data?.error || "未知错误"}`)
    error.status = res.status
    throw error
  }
  return data || {}
}

/**
 * 用 bootstrap / userinfo 的 user 信息补充凭据（uid/name/email/metadata），从不抛错。
 * 优先 bootstrap（含 user.id）；失败则退回 userinfo（sub 即用户 ID）。
 * 参数 auth: 凭据对象；参数 signal: 可选取消信号；
 * 返回补充后的凭据。
 */
export async function enrichAuth(auth, signal) {
  let uid = auth.uid
  let name = auth.name
  let email = auth.email
  try {
    const data = await fetchBootstrap(auth, { signal })
    const user = data?.user || {}
    if (user.id) {
      uid = String(user.id)
      name = user.name || user.email || name || uid
      email = user.email || email
      console.log(`[freecode] bootstrap ok uid=${uid}`)
    } else {
      console.warn("[freecode] bootstrap 响应缺少 user.id")
    }
  } catch (error) {
    console.warn(`[freecode] bootstrap 失败 status=${error?.status ?? "-"} msg=${error?.message || error}`)
    try {
      const info = await fetchUserinfo(auth, { signal })
      if (info.sub) {
        uid = String(info.sub)
        name = info.name || info.email || name || uid
        email = info.email || email
        console.log(`[freecode] userinfo ok uid=${uid}`)
      }
    } catch (infoError) {
      console.warn(`[freecode] userinfo 失败 status=${infoError?.status ?? "-"} msg=${infoError?.message || infoError}`)
    }
  }
  if (!uid) return auth
  return {
    ...auth,
    uid,
    name,
    email,
    metadata: {
      ...(auth.metadata || {}),
      userId: uid,
      name,
      ...(email ? { email } : {}),
    },
  }
}
