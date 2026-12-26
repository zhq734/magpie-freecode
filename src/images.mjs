/**
 * FreeCode 图片附件处理：把请求里的图片 URL 转成 prompt 的 files 数组。
 * 上游约束（前端 schema）：每次 prompt 最多 4 个文件，仅 image/png|jpeg|webp|gif，
 * 单张解码后 <= 2,000,000 字节，总 uri 长度 <= 2,800,000 字符。
 * 创建者：zhenghq
 */
import { MAX_FILES_URI_CHARS, MAX_IMAGE_BYTES, MAX_PROMPT_FILES } from "./constants.mjs"

const DATA_URL_RE = /^data:(image\/(?:png|jpeg|webp|gif));base64,([A-Za-z0-9+/]*={0,2})$/
const MIME_EXT = { "image/png": "png", "image/jpeg": "jpeg", "image/webp": "webp", "image/gif": "gif" }
const DOWNLOAD_TIMEOUT_MS = 10_000

/**
 * 构造带 status 的 Error（供 errorResponse 转成 4xx）。
 * 参数 message: 错误信息；返回 Error。
 */
function badRequest(message) {
  return Object.assign(new Error(message), { status: 400 })
}

/**
 * 校验并规整单张 data URL（image/jpg 归一为 image/jpeg）。
 * 参数 url: 图片 data URL；返回 { uri, mime, bytes }；不合法抛 400 Error。
 */
export function parseImageDataUrl(url) {
  let normalized = String(url || "").trim()
  if (/^data:image\/jpg[;,]/i.test(normalized)) normalized = normalized.replace(/^data:image\/jpg/i, "data:image/jpeg")
  const match = DATA_URL_RE.exec(normalized)
  if (!match) throw badRequest("仅支持 png/jpeg/webp/gif 的 base64 图片")
  const b64 = match[2]
  if (b64.length % 4 !== 0) throw badRequest("图片 base64 数据格式非法")
  const pad = b64.endsWith("==") ? 2 : b64.endsWith("=") ? 1 : 0
  const bytes = (b64.length * 3) / 4 - pad
  if (bytes > MAX_IMAGE_BYTES) {
    throw badRequest(`图片过大（${(bytes / 1048576).toFixed(1)}MB，freecode 单张上限约 1.9MB）`)
  }
  return { uri: normalized, mime: match[1], bytes }
}

/**
 * 下载远程图片并转成 data URL（10 秒超时、单张上限 2MB、仅 png/jpeg/webp/gif）。
 * 参数 url: http(s) 图片地址；参数 signal: 取消信号；返回 data URL 字符串。
 */
async function downloadImage(url, signal) {
  const controller = new AbortController()
  const onAbort = () => controller.abort(signal?.reason)
  if (signal?.aborted) controller.abort(signal.reason)
  else signal?.addEventListener?.("abort", onAbort, { once: true })
  const timer = setTimeout(() => controller.abort(new Error("timeout")), DOWNLOAD_TIMEOUT_MS)
  try {
    const res = await fetch(url, {
      signal: controller.signal,
      headers: { accept: "image/png,image/jpeg,image/webp,image/gif" },
    })
    if (!res.ok) throw badRequest(`下载图片失败：HTTP ${res.status}`)
    const rawType = String(res.headers?.get?.("content-type") || "").split(";")[0].trim().toLowerCase()
    const mime = rawType === "image/jpg" ? "image/jpeg" : rawType
    if (!MIME_EXT[mime]) throw badRequest(`不支持的图片类型：${rawType || "未知"}`)
    const buf = Buffer.from(await res.arrayBuffer())
    if (buf.length > MAX_IMAGE_BYTES) {
      throw badRequest(`图片过大（${(buf.length / 1048576).toFixed(1)}MB，freecode 单张上限约 1.9MB）`)
    }
    return `data:${mime};base64,${buf.toString("base64")}`
  } catch (error) {
    if (error?.status) throw error
    if (signal?.aborted) throw error
    throw badRequest(`下载图片失败：${error?.message || error}`)
  } finally {
    clearTimeout(timer)
    signal?.removeEventListener?.("abort", onAbort)
  }
}

/**
 * 把一组图片 URL 解析成 freecode prompt 的 files 条目；超出 4 张时保留最近 4 张。
 * 参数 urls: 图片 URL 数组；参数 options: { signal }；
 * 返回 { files: [{ name, uri }], omitted: number }。
 */
export async function resolveImageFiles(urls, { signal } = {}) {
  const list = (Array.isArray(urls) ? urls : []).filter((url) => typeof url === "string" && url.trim())
  const kept = list.slice(-MAX_PROMPT_FILES)
  const omitted = list.length - kept.length
  const files = []
  for (let i = 0; i < kept.length; i += 1) {
    const url = kept[i].trim()
    const uri = /^https?:\/\//i.test(url) ? await downloadImage(url, signal) : parseImageDataUrl(url).uri
    const mime = /^data:(image\/[a-z]+);/.exec(uri)?.[1] || "image/png"
    files.push({ name: `image-${i + 1}.${MIME_EXT[mime] || "png"}`, uri })
  }
  const total = files.reduce((sum, file) => sum + file.uri.length, 0)
  if (total > MAX_FILES_URI_CHARS) throw badRequest("图片总大小超过 freecode 限制（约 2.8MB）")
  return { files, omitted }
}
