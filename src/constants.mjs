/**
 * FreeCode 站点与协议常量。
 * 创建者：zhenghq
 */

/** 插件 provider 标识（A2P 宿主用它做账号归属与路由） */
export const PROVIDER = "freecode"

/** 面板显示的 provider 名称 */
export const PROVIDER_NAME = "FreeCode"

/** 认证与 API 所在源 */
export const AUTH_ORIGIN = "https://auth.freecode.sh"

/** 网页站点源（WS 的 Origin 头用） */
export const SITE_ORIGIN = "https://freecode.sh"

/** 认证 API 前缀 */
export const API_BASE = `${AUTH_ORIGIN}/api`

/** workspace API 前缀（资源服务器在 api.freecode.sh；auth 域名同一路径只认浏览器会话 cookie） */
export const WORKSPACE_BASE = "https://api.freecode.sh/api/workspace"

/** RFC 8707 资源标识符：只有带上它签发的令牌 aud 才被 workspace API 接受 */
export const RESOURCE = "https://api.freecode.sh"

/** 设备码登录使用的公开客户端 ID（freecode 官方 CLI 同款） */
export const CLIENT_ID = "freecode-cli"

/** 宿主协议识别用的 SDK 名（chat/completions 兼容协议） */
export const SDK = "@ai-sdk/openai-compatible"

/** 思考摘要文本前缀：带此前缀的 reasoning 段需剥掉前缀后输出 */
export const REASONING_PREFIX = "[freecode:neon-summary]"

/** 出站请求 User-Agent */
export const USER_AGENT = "freecode-cli"

/** WS 事件流地址前缀（DPoP 的 htu 用 https 版本） */
export const WS_EVENTS_BASE = `wss://api.freecode.sh/api/workspace/projects`

/** 模型 ID 必须满足的正则（fundedModel 参数校验） */
export const MODEL_ID_RE = /^[a-z][a-z0-9-]{0,31}$/

/**
 * 静态兜底模型表（与 freecode 前端内置列表保持一致）。
 * funded-models 接口不可用时返回它，保证宿主模型列表不为空。
 */
export const STATIC_MODELS = Object.freeze([
  { id: "free", label: "DeepSeek 4.1 Flash 12-14" },
  { id: "muse-ember", label: "Muse Ember 1.1" },
  { id: "gpt-astra", label: "GPT-6.3 Astra" },
  { id: "ergo", label: "Ergo" },
  { id: "gemini-neon", label: "Gemini Helium" },
])

/** 模型上下文与最大输出（前端内置 Ie = {context: 2e5, output: 32768}） */
export const MODEL_LIMITS = Object.freeze({ context: 200000, output: 32768 })

/** prompt files 附件上限（前端 schema Ki：最多 4 个文件，总 uri 长度 <= 2,800,000） */
export const MAX_PROMPT_FILES = 4
export const MAX_FILES_URI_CHARS = 2_800_000

/** 单张图片解码后的字节上限（前端 schema Hi = 2,000,000） */
export const MAX_IMAGE_BYTES = 2_000_000

/** freecode prompt 文本上限（上游报错：Enter a request under 16,000 characters.） */
export const MAX_PROMPT_CHARS = 16_000
