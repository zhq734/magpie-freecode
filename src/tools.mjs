/**
 * FreeCode 工具调用模拟与消息归一化。
 * freecode workspace 的 prompt 接口只接受纯文本（没有 OpenAI tools 字段），
 * 这里把客户端 tools 定义注入提示词，并把模型输出的 ```tool_call 代码块解析回 OpenAI tool_calls。
 * 创建者：zhenghq
 */
import { MAX_PROMPT_CHARS } from "./constants.mjs"

/** 工具调用块起始围栏（与提示词约定一致） */
export const TOOL_CALL_FENCE = "```tool_call"
const XML_OPEN = "<tool_call>"
const XML_CLOSE = "</tool_call>"
/** 工具检索/加载器名称（列表里没有直接可用的工具时先调用它） */
const SEARCH_TOOL_RE = /^(search_tools|tool_search|search_tool|find_tools|list_tools)$/i

/** 默认工具调用要求（附加在本轮消息末尾，提醒模型优先调用客户端工具而不是回答“无法联网/无法调用”） */
export const TOOL_REMINDER = "[工具调用要求] 先判断本轮是否需要调用上面的客户端工具（联网查询、实时信息、读写文件、执行操作等）。需要时必须输出 ```tool_call 代码块调用工具，客户端会执行并把结果返回给你；不要直接回答「我无法联网 / 无法调用工具 / 查不到」。只有确实不需要任何工具时才直接回答。"

/**
 * 把 content（字符串或 parts 数组）归一化为纯文本。
 * 参数 content: 消息 content 字段；返回文本字符串。
 */
export function contentText(content) {
  if (typeof content === "string") return content
  if (Array.isArray(content)) {
    return content
      .map((part) => {
        if (!part) return ""
        if (typeof part === "string") return part
        if (part.type === "text" || part.type === "input_text" || part.type === "output_text") return String(part.text ?? "")
        return ""
      })
      .filter(Boolean)
      .join("")
  }
  if (content && typeof content === "object" && typeof content.text === "string") return content.text
  return ""
}

/**
 * 从图片 part（image_url / input_image / image）中取图片 URL。
 * 参数 part: content part 对象；返回 URL 字符串（无法识别返回 ""）。
 */
function imagePartUrl(part) {
  if (part.type === "image_url") {
    const ref = part.image_url
    return typeof ref === "string" ? ref : typeof ref?.url === "string" ? ref.url : ""
  }
  if (part.type === "input_image" || part.type === "image") {
    if (typeof part.image_url === "string") return part.image_url
    if (typeof part.image_url?.url === "string") return part.image_url.url
    if (part.type === "image" && part.source?.type === "base64" && part.source.data) {
      return `data:${part.source.media_type || "image/png"};base64,${part.source.data}`
    }
    if (part.type === "image" && part.source?.type === "url" && part.source.url) return String(part.source.url)
  }
  return ""
}

/**
 * 拆出消息 content 中的文本与图片 URL。
 * 参数 content: 消息 content（字符串或 parts 数组）；
 * 返回 { text, images }（images 为 data URL 或 http(s) URL 数组）。
 */
export function splitContent(content) {
  if (typeof content === "string") return { text: content, images: [] }
  if (!Array.isArray(content)) {
    if (content && typeof content === "object" && typeof content.text === "string") return { text: content.text, images: [] }
    return { text: "", images: [] }
  }
  const texts = []
  const images = []
  for (const part of content) {
    if (!part) continue
    if (typeof part === "string") {
      texts.push(part)
      continue
    }
    if (part.type === "text" || part.type === "input_text" || part.type === "output_text") {
      texts.push(String(part.text ?? ""))
      continue
    }
    const url = imagePartUrl(part)
    if (url) images.push(url)
  }
  return { text: texts.join(""), images }
}

/**
 * 把工具调用 arguments 统一成 JSON 字符串。
 * 参数 args: 字符串/对象/空；返回 JSON 字符串。
 */
function stringifyArgs(args) {
  if (typeof args === "string") return args || "{}"
  if (args === undefined || args === null) return "{}"
  try {
    return JSON.stringify(args)
  } catch {
    return "{}"
  }
}

/**
 * 把 tool_calls 的 arguments 字符串解析回对象（失败则保留原值）。
 * 参数 args: 字符串或对象；返回对象或字符串。
 */
function argsAsObject(args) {
  if (args && typeof args === "object") return args
  const text = String(args ?? "")
  try {
    const parsed = JSON.parse(text)
    return parsed && typeof parsed === "object" ? parsed : text
  } catch {
    return text
  }
}

/**
 * 归一化请求 messages：system/developer 合并为 system，其余转为文本/图片/工具调用/工具结果条目。
 * 参数 messages: 原始 messages 数组；返回 { system, items, firstUser, lastUser }。
 */
export function normalizeMessages(messages = []) {
  const systemParts = []
  const items = []
  for (const message of Array.isArray(messages) ? messages : []) {
    if (!message || typeof message !== "object") continue
    const role = message.role
    if (role === "system" || role === "developer") {
      const text = contentText(message.content)
      if (text) systemParts.push(text)
      continue
    }
    if (role === "user") {
      const { text, images } = splitContent(message.content)
      items.push({ role: "user", text, images })
      continue
    }
    if (role === "assistant") {
      const toolCalls = []
      for (const call of Array.isArray(message.tool_calls) ? message.tool_calls : []) {
        const fn = call?.function
        if (!fn || typeof fn.name !== "string" || !fn.name) continue
        toolCalls.push({ id: String(call.id || ""), name: fn.name, arguments: stringifyArgs(fn.arguments) })
      }
      items.push({ role: "assistant", text: contentText(message.content), toolCalls })
      continue
    }
    if (role === "tool" || role === "function") {
      items.push({
        role: "tool",
        text: contentText(message.content),
        toolCallId: String(message.tool_call_id || message.name || ""),
        name: String(message.name || ""),
      })
    }
  }
  const first = items.find((item) => item.role === "user")
  const last = [...items].reverse().find((item) => item.role === "user")
  /** 取用户消息的会话指纹文本（纯图片时用图片前缀与长度区分） */
  const signature = (item) => {
    if (!item) return ""
    if (item.text) return item.text
    const image = item.images?.[0] || ""
    return image ? `[图片]${image.slice(0, 64)}:${image.length}` : ""
  }
  return {
    system: systemParts.join("\n\n"),
    items,
    firstUser: signature(first),
    lastUser: signature(last),
  }
}

/**
 * 归一化客户端工具定义（兼容 OpenAI tools 数组与旧版 functions 数组）。
 * 参数 payload: chat/completions 请求体；返回 { tools, fingerprint }。
 */
export function normalizeTools(payload) {
  const tools = []
  for (const item of Array.isArray(payload?.tools) ? payload.tools : []) {
    if (!item || typeof item !== "object") continue
    const fn = item.function && typeof item.function === "object" ? item.function : item
    if (typeof fn.name !== "string" || !fn.name) continue
    tools.push({
      name: fn.name,
      description: typeof fn.description === "string" ? fn.description : "",
      parameters: fn.parameters ?? fn.input_schema ?? { type: "object", properties: {} },
    })
  }
  if (!tools.length && Array.isArray(payload?.functions)) {
    for (const fn of payload.functions) {
      if (!fn || typeof fn.name !== "string" || !fn.name) continue
      tools.push({
        name: fn.name,
        description: typeof fn.description === "string" ? fn.description : "",
        parameters: fn.parameters ?? { type: "object", properties: {} },
      })
    }
  }
  // 工具检索器排在最前：渲染顺序与指纹一致，复用会话收到新提示词后模型也能先看到检索器
  const ordered = tools.length
    ? [...tools.filter((tool) => SEARCH_TOOL_RE.test(tool.name)), ...tools.filter((tool) => !SEARCH_TOOL_RE.test(tool.name))]
    : []
  return { tools: ordered, fingerprint: ordered.length ? toolsFingerprint(ordered) : "" }
}

/**
 * 计算工具定义指纹（FNV-1a 32 位 + 长度），用于检测同一会话的工具定义是否变化。
 * 参数 tools: 归一化工具数组；返回指纹字符串。
 */
export function toolsFingerprint(tools) {
  const text = JSON.stringify(tools)
  let hash = 0x811c9dc5
  for (let i = 0; i < text.length; i += 1) {
    hash ^= text.charCodeAt(i)
    hash = Math.imul(hash, 0x01000193)
  }
  return `${(hash >>> 0).toString(16)}:${text.length}`
}

/**
 * 根据 tools / tool_choice / parallel_tool_calls 决定是否启用工具模拟并给出本轮约束。
 * 参数 payload: 请求体；参数 tools: 归一化工具数组；返回 { enabled, constraint }。
 */
export function toolPolicy(payload, tools) {
  if (!tools.length) return { enabled: false, constraint: "" }
  const choice = payload?.tool_choice
  if (choice === "none") return { enabled: false, constraint: "" }
  // 默认附加提醒：文本模拟下模型容易直接回答“无法联网/无法调用工具”，每轮末尾都要强调
  let constraint = TOOL_REMINDER
  if (choice === "required" || choice === "any") {
    constraint = "[本轮要求] 必须先调用至少一个工具，不能直接给出最终回答。"
  } else if (choice && typeof choice === "object") {
    const name = choice.function?.name || choice.name || ""
    if (name) constraint = `[本轮要求] 必须调用工具 ${name}，不要调用其它工具。`
  }
  if (payload?.parallel_tool_calls === false) {
    constraint = `${constraint ? `${constraint}\n` : ""}[本轮要求] 每次最多调用一个工具。`
  }
  // 每轮附上客户端工具名清单：复用会话时模型会认为“本轮没有工具定义”，也常误走 freecode 原生工具通道
  const names = tools.slice(0, 40).map((tool) => tool.name)
  const listed = names.length < tools.length ? `${names.join("、")} 等 ${tools.length} 个` : names.join("、")
  constraint = `${constraint}\n[客户端工具] 本轮可用客户端工具：${listed}。只能通过回复正文里的 \`\`\`tool_call 代码块调用；平台原生函数调用通道里没有这些工具（原生调用会报 No tool named ...），不要用原生通道，也不要调用 freecode 自带的 web_search / web_read / shell 等工具。`
  return { enabled: true, constraint }
}

/**
 * 把文本截断到 maxChars 以内：保留头部 30% 与尾部 70%，中间插入省略标记。
 * 参数 text: 原文本；参数 maxChars: 最大字符数；返回截断后的文本。
 */
export function clipText(text, maxChars) {
  const value = String(text ?? "")
  const limit = Math.max(0, Math.floor(maxChars))
  if (value.length <= limit) return value
  const marker = "\n…（内容过长已省略）…\n"
  if (limit <= marker.length + 2) return value.slice(0, limit)
  const remain = limit - marker.length
  const head = Math.ceil(remain * 0.3)
  const tail = remain - head
  return `${value.slice(0, head)}${marker}${value.slice(value.length - tail)}`
}

/**
 * 精简 JSON Schema（去噪字段、截断描述、限制深度），用于提示词超长时的紧凑工具定义。
 * 参数 value: schema 值；参数 depth: 当前深度；返回精简后的值。
 */
export function shrinkSchema(value, depth = 0) {
  if (value === null || typeof value !== "object") return value
  if (Array.isArray(value)) return depth >= 6 ? [] : value.map((item) => shrinkSchema(item, depth + 1))
  const out = {}
  for (const [key, item] of Object.entries(value)) {
    if (key === "$schema" || key === "title" || key === "examples" || key === "additionalProperties") continue
    if (key === "description" && typeof item === "string") {
      const flat = item.replace(/\s+/g, " ").trim()
      out[key] = flat.length > 80 ? flat.slice(0, 80) : flat
      continue
    }
    if (depth >= 6 && (key === "properties" || key === "items")) continue
    out[key] = shrinkSchema(item, depth + 1)
  }
  return out
}

/**
 * 把工具定义渲染为提示词文本：角色说明、tool_call 输出格式与 JSON Schema 清单。
 * 参数 tools: 归一化工具数组；参数 options.compact: 是否输出紧凑版（超长裁剪时使用）；
 * 返回提示词文本。
 */
export function renderToolsBlock(tools, { compact = false } = {}) {
  // 工具检索器排到清单最前：模型更容易先看到并调用检索器（只下发核心工具的延迟加载环境）
  const searchTool = tools.find((tool) => SEARCH_TOOL_RE.test(tool.name))
  const ordered = searchTool
    ? [...tools.filter((tool) => SEARCH_TOOL_RE.test(tool.name)), ...tools.filter((tool) => !SEARCH_TOOL_RE.test(tool.name))]
    : tools
  const lines = [
    "# 客户端工具调用模式（必须遵守）",
    "下方列出的工具由客户端真实执行（联网搜索、查询实时数据、读写文件等都由客户端完成）。你自己无法联网或执行命令，但只要你按下面的格式输出 tool_call 代码块，客户端就会立刻执行该工具，并把结果作为下一条消息返回给你。",
    "",
    "规则：",
    "- 当问题需要实时信息、外部数据，或下方任一工具能完成时，本轮必须调用工具，不要回答「我无法联网 / 无法调用工具 / 查不到实时信息」之类的推托。",
    "- 调用工具时只输出一个或多个如下格式的代码块（代码块之后本轮即结束，不要输出其它解释文字）：",
    TOOL_CALL_FENCE,
    '{"name":"工具名称","arguments":{参数对象}}',
    "```",
  ]
  if (searchTool) {
    lines.push(
      `- ${searchTool.name} 是工具检索/加载器：列表里没有直接可用的工具（例如天气、网页搜索、抓取）或不确定用哪个工具时，本轮必须先调用 ${searchTool.name} 检索可用工具，拿到结果后再调用检索到的工具；不要直接回答「查不到 / 无法调用」。`,
      "  调用格式示例（query 换成所需能力的关键词）：",
      TOOL_CALL_FENCE,
      JSON.stringify({ name: searchTool.name, arguments: { query: "所需能力关键词" } }),
      "```",
    )
  }
  lines.push(
    "- 多个并行调用写多个 tool_call 块；arguments 必须是符合下方 JSON Schema 的 JSON 对象。",
    "- 工具结果会以「[工具结果 tool_call_id=...]」消息返回；不要编造工具结果。",
    "- 只有完全不依赖任何工具、你能直接确定的通用问题，才直接输出最终答案。",
    "- 不要使用 freecode 自带的工作区原生工具（web_search / web_read / shell / 读写文件等）：它们不是客户端工具；客户端工具也只能用上面的 ```tool_call 代码块调用（平台原生函数调用通道里没有这些工具）。",
    "## 可用工具",
  )
  for (const tool of ordered) {
    if (compact) {
      const desc = String(tool.description || "").replace(/\s+/g, " ").trim()
      lines.push(`- ${tool.name}：${desc.length > 200 ? `${desc.slice(0, 200)}…` : desc}｜参数：${JSON.stringify(shrinkSchema(tool.parameters))}`)
    } else {
      lines.push("```json", JSON.stringify({ name: tool.name, description: tool.description, parameters: tool.parameters }), "```")
    }
  }
  return lines.join("\n")
}

/**
 * 在字符上限内拼接提示词片段：超限时优先换紧凑工具定义，再截断正文（保留头尾）。
 * 参数 parts: [{ kind, text }]，kind 为 system/tools/body/constraint/note；
 * 参数 compactToolsBlock: 紧凑工具定义（可为空）；
 * 参数 max: 字符上限（默认 MAX_PROMPT_CHARS）；
 * 返回拼接后的文本；固定内容本身就超限时抛出带 status=400 的错误。
 */
export function fitPromptParts(parts, compactToolsBlock = "", max = MAX_PROMPT_CHARS) {
  let list = (Array.isArray(parts) ? parts : [])
    .filter((part) => part && typeof part.text === "string" && part.text.trim())
    .map((part) => ({ kind: part.kind || "other", text: part.text }))
  if (!list.length) return ""
  /** 拼接片段并统计长度 */
  const join = (items) => items.map((part) => part.text).join("\n\n")
  let text = join(list)
  if (text.length <= max) return text

  const toolsIndex = list.findIndex((part) => part.kind === "tools")
  let bodyIndex = -1
  for (let i = list.length - 1; i >= 0; i -= 1) {
    if (list[i].kind === "body") {
      bodyIndex = i
      break
    }
  }
  // 1) 工具定义超长：先换紧凑版
  if (toolsIndex >= 0 && compactToolsBlock && compactToolsBlock.length < list[toolsIndex].text.length) {
    const compactList = list.map((part, i) => (i === toolsIndex ? { ...part, text: compactToolsBlock } : part))
    const compactText = join(compactList)
    if (compactText.length < text.length) {
      list = compactList
      text = compactText
    }
    if (text.length <= max) return text
  }

  /** 无法再缩小时抛出明确错误（上游会返回 400） */
  const tooLong = (detail) => Object.assign(
    new Error(`freecode 单次提示词上限 ${max} 字符：${detail}`),
    { status: 400 },
  )
  const seps = 2 * Math.max(0, list.length - 1)
  /** 拼接固定部分（非 tools/body）长度（含分隔符） */
  const countFixed = (items) => items.reduce((sum, part, i) => sum + (i === toolsIndex || i === bodyIndex ? 0 : part.text.length), seps)
  let fixedLen = countFixed(list)
  const origTools = toolsIndex >= 0 ? list[toolsIndex].text : ""
  const origBody = bodyIndex >= 0 ? list[bodyIndex].text : ""
  const bodyFloor = Math.min(origBody.length, 1000)
  const toolsFloor = toolsIndex >= 0 ? Math.min(origTools.length, 2000) : 0
  // 0) 系统提示等固定内容本身超出预算：优先裁剪 system（保留头尾），至少给正文与工具定义留出最小空间
  if (fixedLen + bodyFloor + toolsFloor > max) {
    const beforeFixed = fixedLen
    let excess = fixedLen + bodyFloor + toolsFloor - max
    const fixedIndexes = list
      .map((_, i) => i)
      .filter((i) => i !== toolsIndex && i !== bodyIndex)
      .sort((a, b) => (list[a].kind === "system" ? 0 : 1) - (list[b].kind === "system" ? 0 : 1))
    for (const i of fixedIndexes) {
      if (excess <= 0) break
      const textPart = list[i].text
      if (!textPart.length) continue
      const keep = Math.max(0, textPart.length - excess)
      excess -= textPart.length - keep
      list[i] = { ...list[i], text: clipText(textPart, keep) }
    }
    fixedLen = countFixed(list)
    if (fixedLen + bodyFloor + toolsFloor > max) throw tooLong(`系统提示与本轮要求共 ${fixedLen} 字符，无法容纳正文`)
    console.log(`[freecode] 系统提示等固定内容 ${beforeFixed} 字符超出预算，已裁剪为 ${fixedLen} 字符（保留头尾）`)
  }
  const allowance = max - fixedLen
  if (allowance <= 0) throw tooLong(`系统提示与本轮要求已占 ${fixedLen} 字符，无法容纳正文`)

  // 2) 无工具定义：直接裁正文
  if (toolsIndex < 0) {
    if (bodyIndex < 0) return join(list)
    const bodyText = clipText(origBody, allowance)
    return join(list.map((part, i) => (i === bodyIndex ? { ...part, text: bodyText } : part)))
  }
  // 3) 工具定义超预算：先压缩，再截断
  let toolsText = origTools
  if (toolsText.length > allowance - bodyFloor) {
    if (compactToolsBlock && compactToolsBlock.length < toolsText.length) toolsText = compactToolsBlock
    const cap = allowance - bodyFloor
    if (cap <= 0) throw tooLong(`系统提示与工具定义已占 ${max - allowance} 字符，无法容纳正文`)
    if (toolsText.length > cap) {
      const suffix = "\n…（工具定义过长已截断；未列出的工具不可调用）"
      toolsText = cap > suffix.length + 20
        ? `${toolsText.slice(0, cap - suffix.length)}${suffix}`
        : toolsText.slice(0, cap)
    }
  }
  // 4) 正文按剩余预算裁头尾
  const bodyBudget = allowance - toolsText.length
  if (bodyBudget < 0) throw tooLong(`系统提示与工具定义已占 ${max - allowance} 字符，无法容纳正文`)
  const bodyText = bodyIndex >= 0 ? clipText(origBody, bodyBudget) : ""
  const finalText = join(list.map((part, i) => (i === toolsIndex
    ? { ...part, text: toolsText }
    : i === bodyIndex ? { ...part, text: bodyText } : part)))
  return finalText.length > max ? clipText(finalText, max) : finalText
}

/**
 * 返回文本末尾可能是起始标记前缀的最长长度（避免跨 chunk 拆开的标记前半截被当正文输出）。
 * 参数 text: 待检查文本；参数 markers: 起始标记数组；返回长度。
 */
function partialTail(text, markers) {
  let max = 0
  for (const marker of markers) {
    const limit = Math.min(marker.start.length - 1, text.length)
    for (let len = limit; len > max; len -= 1) {
      if (marker.start.startsWith(text.slice(text.length - len))) {
        max = len
        break
      }
    }
  }
  return max
}

/**
 * 创建工具调用流解析器：从模型正文流中识别 ```tool_call / <tool_call> 块并回调。
 * 参数 handler: { onContent(text), onToolCall({ name, arguments }) }；
 * 返回 { push(text), flush(), count }。
 */
export function createToolCallParser({ onContent, onToolCall } = {}) {
  const markers = [
    { start: TOOL_CALL_FENCE, end: "```" },
    { start: XML_OPEN, end: XML_CLOSE },
  ]
  let buf = ""
  let block = null
  let count = 0

  /** 把块内容解析为工具调用；非法 JSON 原样按正文输出，避免静默丢字 */
  function resolveBlock(raw, current) {
    let parsed = null
    try {
      parsed = JSON.parse(raw.trim())
    } catch {}
    if (parsed && typeof parsed === "object" && typeof parsed.name === "string" && parsed.name) {
      const args = typeof parsed.arguments === "string" ? parsed.arguments || "{}" : JSON.stringify(parsed.arguments ?? {})
      count += 1
      onToolCall?.({ name: parsed.name, arguments: args })
      return
    }
    onContent?.(`${current.start}${raw}${current.end}`)
  }

  /** 尽可能从缓冲区消费正文与完整工具调用块 */
  function drain() {
    for (;;) {
      if (block) {
        const index = buf.indexOf(block.end)
        if (index < 0) return
        const raw = buf.slice(0, index)
        buf = buf.slice(index + block.end.length)
        const current = block
        block = null
        resolveBlock(raw, current)
        continue
      }
      let hit = null
      for (const marker of markers) {
        const index = buf.indexOf(marker.start)
        if (index >= 0 && (!hit || index < hit.index)) hit = { index, marker }
      }
      if (hit) {
        if (hit.index > 0) onContent?.(buf.slice(0, hit.index))
        buf = buf.slice(hit.index + hit.marker.start.length)
        block = hit.marker
        continue
      }
      const keep = partialTail(buf, markers)
      if (buf.length > keep) {
        onContent?.(buf.slice(0, buf.length - keep))
        buf = buf.slice(buf.length - keep)
      }
      return
    }
  }

  return {
    /** 追加一段正文增量并尽量解析 */
    push(text) {
      if (typeof text !== "string" || !text) return
      buf += text
      drain()
    },
    /** 流结束时调用：把未闭合的块与残余文本按正文输出 */
    flush() {
      if (block) {
        onContent?.(`${block.start}${buf}`)
        buf = ""
        block = null
      } else if (buf) {
        onContent?.(buf)
        buf = ""
      }
    },
    get count() { return count },
  }
}

/**
 * 取最后一条 assistant 消息之后的消息（工具结果或新一轮用户输入）；无 assistant 时返回全部。
 * 参数 items: normalizeMessages 的 items；返回数组。
 */
export function pendingAfterAssistant(items = []) {
  for (let i = items.length - 1; i >= 0; i -= 1) {
    if (items[i].role === "assistant") return items.slice(i + 1)
  }
  return items.slice()
}

/**
 * 格式化一条工具结果消息（增量发送给模型）。
 * 参数 item: 归一化 tool 条目；返回文本。
 */
export function formatToolResult(item) {
  const name = item.name ? ` name=${item.name}` : ""
  return `[工具结果 tool_call_id=${item.toolCallId || "unknown"}${name}]\n${item.text}\n[/工具结果]`
}

/**
 * 格式化一条 assistant 消息（正文 + 还原成 tool_call 块的调用记录）。
 * 参数 item: 归一化 assistant 条目；返回文本。
 */
export function formatAssistant(item) {
  const parts = []
  if (item.text) parts.push(item.text)
  for (const call of item.toolCalls || []) {
    parts.push(`${TOOL_CALL_FENCE}\n${JSON.stringify({ name: call.name, arguments: argsAsObject(call.arguments) })}\n\`\`\``)
  }
  return parts.join("\n")
}

/**
 * 把一批待发送条目拼成一轮增量文本（user 文本 + 工具结果块）。
 * 参数 items: 归一化消息数组；返回文本。
 */
export function composeTurnText(items = []) {
  return items
    .filter((item) => item.role === "user" || item.role === "tool")
    .map((item) => (item.role === "tool" ? formatToolResult(item) : item.text || (item.images?.length ? "[用户发送了图片]" : "")))
    .filter((text) => text && text.trim())
    .join("\n\n")
}

/**
 * 把完整对话历史序列化成文本（新建项目 / 重建项目时一次性发送）。
 * 参数 items: 归一化消息数组；返回文本。
 */
export function composeTranscript(items = []) {
  return items
    .map((item) => {
      if (item.role === "user") return `[用户]\n${item.text || (item.images?.length ? "[用户发送了图片]" : "")}`
      if (item.role === "assistant") return `[助手]\n${formatAssistant(item)}`
      if (item.role === "tool") return formatToolResult(item)
      return ""
    })
    .filter(Boolean)
    .join("\n\n")
}
