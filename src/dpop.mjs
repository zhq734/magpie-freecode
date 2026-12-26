/**
 * DPoP（RFC 9449）ES256 证明生成与相关编码工具。
 * freecode 的 access/refresh token 都与 DPoP 公钥绑定（cnf.jkt），
 * 每次换令牌与资源请求都必须带同一密钥签出的 proof。
 * 创建者：zhenghq
 */

const encoder = new TextEncoder()

/**
 * base64url 编码（无填充）。
 * 参数 bytes: 待编码的字节序列（Uint8Array / ArrayBuffer）；
 * 返回 base64url 字符串。
 */
export function b64url(bytes) {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
  let binary = ""
  for (let i = 0; i < view.length; i += 1) binary += String.fromCharCode(view[i])
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "")
}

/**
 * 计算 SHA-256 摘要。
 * 参数 data: 字符串或字节序列；返回 32 字节的 Uint8Array。
 */
async function sha256(data) {
  const input = typeof data === "string" ? encoder.encode(data) : data
  return new Uint8Array(await crypto.subtle.digest("SHA-256", input))
}

/**
 * 生成 ES256（P-256）DPoP 密钥对并导出为可存档的 JWK。
 * 返回含私钥字段 d 的公私钥 JWK 对象（{kty, crv, x, y, d}）。
 */
export async function generateDpopKey() {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])
  const jwk = await crypto.subtle.exportKey("jwk", pair.privateKey)
  return { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, d: jwk.d }
}

/**
 * 规范化账号凭据里的 DPoP 密钥（兼容被序列化成字符串的旧数据）。
 * 参数 key: JWK 对象或 JSON 字符串；返回 JWK 对象。
 */
export function normalizeKey(key) {
  if (!key) return null
  if (typeof key === "string") {
    try { return JSON.parse(key) } catch { return null }
  }
  if (!key.d || !key.x || !key.y) return null
  return { kty: key.kty || "EC", crv: key.crv || "P-256", x: key.x, y: key.y, d: key.d }
}

/**
 * 计算公钥 JWK 指纹 jkt（RFC 7638 thumbprint，SHA-256 base64url）。
 * 参数 key: 含 x/y/crv 的 JWK；返回指纹字符串。
 */
export async function jwkThumbprint(key) {
  return b64url(await sha256(JSON.stringify({ crv: key.crv, kty: key.kty, x: key.x, y: key.y })))
}

/**
 * 规范化 htu：仅保留 origin + pathname（DPoP 规范要求去掉 query / fragment）。
 * 参数 url: 绝对地址字符串；返回规范化后的字符串。
 */
export function normalizeHtu(url) {
  const parsed = new URL(String(url))
  return parsed.origin + parsed.pathname
}

/**
 * 生成一个 DPoP proof JWT（ES256，IEEE P1363 签名）。
 * 参数 key: JWK（含私钥 d）；
 * 参数 options: { method, url, accessToken?, nonce? }；
 * 返回三段式 JWT 字符串。
 */
export async function dpopProof(key, { method, url, accessToken, nonce } = {}) {
  const jwk = normalizeKey(key)
  if (!jwk) throw new Error("缺少 DPoP 密钥")
  const publicJwk = { crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }
  const header = { typ: "dpop+jwt", alg: "ES256", jwk: publicJwk }
  const payload = {
    jti: crypto.randomUUID(),
    htm: String(method || "GET").toUpperCase(),
    htu: normalizeHtu(url),
    iat: Math.floor(Date.now() / 1000),
  }
  if (accessToken) payload.ath = b64url(await sha256(String(accessToken)))
  if (nonce) payload.nonce = String(nonce)
  const privateKey = await crypto.subtle.importKey(
    "jwk",
    { ...publicJwk, d: jwk.d },
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  )
  const signingInput = `${b64url(encoder.encode(JSON.stringify(header)))}.${b64url(encoder.encode(JSON.stringify(payload)))}`
  const signature = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, encoder.encode(signingInput)))
  return `${signingInput}.${b64url(signature)}`
}

/**
 * 构造带 DPoP 认证的请求头（Authorization: DPoP + DPoP proof 含 ath）。
 * 参数 options: { key, accessToken, method, url, extra? }；
 * 返回可展开传给 fetch 的 headers 普通对象。
 */
export async function dpopHeaders({ key, accessToken, method, url, extra = {} }) {
  return {
    ...extra,
    authorization: `DPoP ${accessToken}`,
    dpop: await dpopProof(key, { method, url, accessToken }),
  }
}
