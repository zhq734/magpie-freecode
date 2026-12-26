/**
 * freecode 插件单元测试（bun test）。
 * 覆盖：DPoP 证明、chat 工具函数、事件通道、SSE 状态机（WS/轮询/失败）、API 401 单飞刷新与 hooks 契约。
 * 创建者：zhenghq
 */
import { afterEach, describe, expect, test } from "bun:test"
import { mkdirSync } from "node:fs"
import FreecodeAuthPlugin from "../index.mjs"
import { b64url, dpopProof, generateDpopKey, jwkThumbprint, normalizeHtu, normalizeKey } from "../src/dpop.mjs"
import {
  _internal,
  beginTurn,
  chunk,
  createChannel,
  createSessionStore,
  errorResponse,
  extractPrompt,
  mapUsage,
  sessionKey,
  stripReasoningPrefix,
} from "../src/chat.mjs"
import { createApi, createRefreshManager, apiError } from "../src/api.mjs"
import { enrichAuth, requestDeviceCode } from "../src/oauth.mjs"
import {
  TOOL_CALL_FENCE,
  clipText,
  composeTranscript,
  composeTurnText,
  createToolCallParser,
  fitPromptParts,
  normalizeTools,
  pendingAfterAssistant,
  renderToolsBlock,
  shrinkSchema,
  toolPolicy,
} from "../src/tools.mjs"
import { parseImageDataUrl, resolveImageFiles } from "../src/images.mjs"

const realFetch = globalThis.fetch
afterEach(() => {
  globalThis.fetch = realFetch
})

/** 构造一个可派发事件的假 WebSocket（EventTarget 兼容 GatewayWebSocket 的最小子集） */
function fakeSocket() {
  const target = new EventTarget()
  return {
    addEventListener: (...args) => target.addEventListener(...args),
    removeEventListener: (...args) => target.removeEventListener(...args),
    dispatch(type, data) {
      const event = new Event(type)
      if (data !== undefined) Object.defineProperty(event, "data", { value: data })
      target.dispatchEvent(event)
    },
    close() {},
  }
}

/** 按脚本依次返回事件、耗尽后给出 __closed__ 的假事件通道 */
function scriptedChannel(events) {
  let index = 0
  return {
    async next(_timeout, signal) {
      if (signal?.aborted) throw new Error("aborted")
      if (index < events.length) return events[index++]
      return { type: "__closed__", code: 1000 }
    },
    close() {},
  }
}

/** 解析 SSE 文本为 JSON 帧或 "[DONE]" */
function parseSse(text) {
  return text
    .split("\n\n")
    .map((block) => block.trim())
    .filter(Boolean)
    .map((block) => {
      expect(block.startsWith("data: ")).toBe(true)
      const payload = block.slice(6)
      return payload === "[DONE]" ? payload : JSON.parse(payload)
    })
}

/** 拼出 SSE 中所有正文增量与思考增量 */
function collect(frames) {
  let content = ""
  let reasoning = ""
  for (const frame of frames) {
    if (frame === "[DONE]") continue
    const delta = frame.choices?.[0]?.delta || {}
    if (typeof delta.content === "string") content += delta.content
    if (typeof delta.reasoning_content === "string") reasoning += delta.reasoning_content
  }
  return { content, reasoning }
}

describe("DPoP（src/dpop.mjs）", () => {
  test("dpopProof 结构正确、不含私钥字段、可被公钥验签", async () => {
    const key = await generateDpopKey()
    const proof = await dpopProof(key, {
      method: "get",
      url: "https://auth.freecode.sh/api/workspace/bootstrap?x=1#y",
      accessToken: "AT-123",
    })
    const [headerPart, payloadPart, signaturePart] = proof.split(".")
    const header = JSON.parse(Buffer.from(headerPart, "base64url").toString("utf8"))
    const payload = JSON.parse(Buffer.from(payloadPart, "base64url").toString("utf8"))
    expect(header.typ).toBe("dpop+jwt")
    expect(header.alg).toBe("ES256")
    expect(header.jwk).toEqual({ crv: "P-256", kty: "EC", x: key.x, y: key.y })
    expect(header.jwk.d).toBeUndefined()
    expect(payload.htm).toBe("GET")
    expect(payload.htu).toBe("https://auth.freecode.sh/api/workspace/bootstrap")
    expect(Math.abs(payload.iat - Math.floor(Date.now() / 1000))).toBeLessThanOrEqual(2)
    expect(payload.jti).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/)
    const expectedAth = b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("AT-123"))))
    expect(payload.ath).toBe(expectedAth)
    const publicKey = await crypto.subtle.importKey(
      "jwk",
      { kty: header.jwk.kty, crv: header.jwk.crv, x: header.jwk.x, y: header.jwk.y },
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    )
    const ok = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      publicKey,
      Buffer.from(signaturePart, "base64url"),
      new TextEncoder().encode(`${headerPart}.${payloadPart}`),
    )
    expect(ok).toBe(true)
  })

  test("normalizeHtu 去掉 query 与 fragment；normalizeKey 接受 JSON 字符串", async () => {
    expect(normalizeHtu("https://a.freecode.sh/p/x/events?history=page&v=2#frag")).toBe("https://a.freecode.sh/p/x/events")
    const key = await generateDpopKey()
    expect(normalizeKey(JSON.stringify(key))).toEqual(key)
    expect(normalizeKey({ x: key.x })).toBeNull()
  })

  test("jwkThumbprint 为 RFC 7638 规范的 SHA-256 base64url", async () => {
    const key = await generateDpopKey()
    const json = JSON.stringify({ crv: "P-256", kty: "EC", x: key.x, y: key.y })
    const expected = b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(json))))
    expect(await jwkThumbprint(key)).toBe(expected)
  })
})

describe("chat 工具函数（src/chat.mjs）", () => {
  test("extractPrompt 提取 system 并区分首条/最后一条 user", () => {
    const prompt = extractPrompt([
      { role: "system", content: "sys1" },
      { role: "developer", content: [{ type: "text", text: "dev" }] },
      { role: "user", content: "第一问" },
      { role: "assistant", content: "答" },
      { role: "user", content: [{ type: "text", text: "第二问" }] },
    ])
    expect(prompt.system).toBe("sys1\n\ndev")
    expect(prompt.firstUser).toBe("第一问")
    expect(prompt.userText).toBe("第二问")
  })

  test("stripReasoningPrefix 只剥前缀；mapUsage 映射到 OpenAI usage", () => {
    expect(stripReasoningPrefix("[freecode:neon-summary]思考")).toBe("思考")
    expect(stripReasoningPrefix("普通思考")).toBe("普通思考")
    expect(mapUsage({ input: 12, output: 8, reasoning: 5, cacheRead: 2 })).toEqual({
      prompt_tokens: 12,
      completion_tokens: 8,
      total_tokens: 20,
      prompt_tokens_details: { cached_tokens: 2 },
      completion_tokens_details: { reasoning_tokens: 5 },
    })
    expect(mapUsage(null)).toBeNull()
  })

  test("sessionKey 对相同 system+首条 user 稳定", async () => {
    const a = await sessionKey("sys", "你好")
    const b = await sessionKey("sys", "你好")
    const c = await sessionKey("sys", "你好!")
    expect(a).toBe(b)
    expect(a).not.toBe(c)
    expect(a).toMatch(/^[0-9a-f]{24}$/)
  })

  test("createSessionStore 读写与删除映射（临时目录）", () => {
    const dir = `${process.env.TMPDIR || "/tmp"}/fc-test-${crypto.randomUUID()}`
    mkdirSync(dir, { recursive: true })
    const store = createSessionStore(dir)
    expect(store.get("u1", "k1")).toBeNull()
    store.set("u1", "k1", "proj-1")
    expect(store.get("u1", "k1")?.projectId).toBe("proj-1")
    store.set("u1", "k2", "proj-2", { toolFp: "fp1" })
    // 新实例从文件读回
    expect(createSessionStore(dir).get("u1", "k1")?.projectId).toBe("proj-1")
    expect(createSessionStore(dir).get("u1", "k2")?.toolFp).toBe("fp1")
    store.delete("u1", "k1")
    expect(createSessionStore(dir).get("u1", "k1")).toBeNull()
  })

  test("createSessionStore entries 按 at 升序返回映射（供旧项目回收）", async () => {
    const { mkdtempSync, writeFileSync } = await import("node:fs")
    const { tmpdir } = await import("node:os")
    const { join } = await import("node:path")
    const dir = mkdtempSync(join(tmpdir(), "fc-store-"))
    writeFileSync(join(dir, "sessions.json"), JSON.stringify({
      u1: {
        kNew: { projectId: "p3", at: 300 },
        kOld: { projectId: "p1", at: 100 },
        kMid: { projectId: "p2", at: 200 },
        kEmpty: { at: 50 },
      },
    }))
    const entries = createSessionStore(dir).entries("u1")
    expect(entries.map((item) => item.key)).toEqual(["kOld", "kMid", "kNew"])
    expect(entries[0].projectId).toBe("p1")
    expect(createSessionStore(dir).entries("other")).toEqual([])
  })

  test("errorResponse：401 带 signIn 与 x-magpie-sign-in，429 带 retry-after", async () => {
    const err401 = errorResponse(Object.assign(new Error("登录已失效"), { signIn: "expired" }))
    expect(err401.status).toBe(401)
    expect(err401.headers.get("x-magpie-sign-in")).toBe("expired")
    expect(await err401.json()).toEqual({ error: { message: "登录已失效" }, signIn: "expired" })
    const err429 = errorResponse(Object.assign(new Error("额度用完"), { status: 429, code: "quota", resetAt: Date.now() + 30_000 }))
    expect(err429.status).toBe(429)
    expect(Number(err429.headers.get("retry-after"))).toBeGreaterThan(0)
  })

  test("apiError 读取 code / resetAt / signIn", () => {
    const err = apiError(429, { code: "daily_limit", message: "到上限了", retry_after_seconds: 30 }, "")
    expect(err.status).toBe(429)
    expect(err.code).toBe("daily_limit")
    expect(err.message).toBe("到上限了")
    expect(err.resetAt).toBeGreaterThan(Date.now() + 25_000)
    expect(apiError(401, { code: "SIGN_IN_REQUIRED" }, "").signIn).toBe("expired")
    const del = apiError(429, { code: "project_delete_rate_limited", message: "删除太频繁", retryAfterMs: 1500 }, "")
    expect(del.resetAt).toBeGreaterThan(Date.now() + 1000)
    expect(del.resetAt).toBeLessThan(Date.now() + 2000)
  })
})

describe("事件通道（createChannel）", () => {
  test("跨 chunk 拆帧、ArrayBuffer 帧、超时 null、关闭通知", async () => {
    const ws = fakeSocket()
    const channel = createChannel(ws)
    ws.dispatch("message", '{"type":"status","status":{"busy":true}}\n{"type":"delta","messageId":"m1","part":"text","text":')
    expect((await channel.next(1000)).type).toBe("status")
    // 同一帧被拆成两个 WebSocket 消息：先挂起 next 再补齐后半段
    const pending = channel.next(1000)
    ws.dispatch("message", '"a"}\n')
    const delta = await pending
    expect(delta.type).toBe("delta")
    expect(delta.text).toBe("a")
    expect(await channel.next(30)).toBeNull()
    ws.dispatch("message", new TextEncoder().encode('{"type":"ready"}\n').buffer)
    expect((await channel.next(1000)).type).toBe("ready")
    ws.dispatch("close")
    const closed = await channel.next(1000)
    expect(closed.type).toBe("__closed__")
    expect(channel.closed).toBe(true)
  })

  test("signal 中止时 next 拒绝", async () => {
    const ws = fakeSocket()
    const channel = createChannel(ws)
    const controller = new AbortController()
    const pending = channel.next(5000, controller.signal)
    controller.abort(new Error("stop"))
    await expect(pending).rejects.toThrow("stop")
  })
})

describe("beginTurn 状态机", () => {
  test("WS：思考（剥前缀）+ 正文 delta/messages 合流 + usage + 结束帧", async () => {
    const events = [
      { type: "delta", messageId: "m2", part: "reasoning", text: "[freecode:neon-summary]思考中" },
      { type: "delta", messageId: "m2", part: "text", text: "你好" },
      {
        type: "messages",
        reasoningDelta: null,
        messages: [
          { id: "m1", type: "user", text: "hi" },
          {
            id: "m2",
            type: "assistant",
            text: "你好，世界",
            usage: { input: 12, output: 8, reasoning: 5, cacheRead: 2 },
            time: { created: 1, completed: 2 },
            outcome: "succeeded",
          },
        ],
      },
      { type: "status", status: { id: "proj-1", busy: false, taskTurn: { id: "t2", outcome: "succeeded" } } },
    ]
    const prepared = {
      api: { call: async () => { throw new Error("unexpected api call") } },
      projectId: "proj-1",
      modelId: "free",
      channel: scriptedChannel(events),
      pre: [],
      initialIds: new Set(["m0"]),
      snapshotStatus: { id: "proj-1", taskTurn: { id: "t1" } },
      submittedId: "m_user",
    }
    const response = beginTurn(prepared)
    expect(response.status).toBe(200)
    expect(response.headers.get("content-type")).toContain("text/event-stream")
    const frames = parseSse(await response.text())
    expect(frames[0].choices[0].delta.role).toBe("assistant")
    const { content, reasoning } = collect(frames)
    expect(content).toBe("你好，世界")
    expect(reasoning).toBe("思考中")
    const finish = frames.find((f) => f !== "[DONE]" && f.choices?.[0]?.finish_reason)
    expect(finish.choices[0].finish_reason).toBe("stop")
    const usageFrame = frames.find((f) => f !== "[DONE]" && Array.isArray(f.choices) && f.choices.length === 0)
    expect(usageFrame.usage.total_tokens).toBe(20)
    expect(usageFrame.usage.prompt_tokens_details.cached_tokens).toBe(2)
    expect(usageFrame.usage.completion_tokens_details.reasoning_tokens).toBe(5)
    expect(frames[frames.length - 1]).toBe("[DONE]")
    // initialIds 里的历史消息不输出
    expect(JSON.stringify(frames)).not.toContain("old")
  })

  test("WS：liveReasoning 增量拼接 + busy=false 收尾（无 taskTurn）", async () => {
    const events = [
      { type: "messages", messages: [], reasoningDelta: "先想" },
      { type: "messages", messages: [], reasoningDelta: "一想" },
      { type: "delta", messageId: "m2", part: "text", text: "答案" },
      { type: "status", status: { id: "proj-1", busy: false } },
    ]
    const response = beginTurn({
      api: { call: async () => { throw new Error("unexpected api call") } },
      projectId: "proj-1",
      modelId: "free",
      channel: scriptedChannel(events),
      pre: [],
      initialIds: new Set(),
      snapshotStatus: null,
      submittedId: "",
    })
    const frames = parseSse(await response.text())
    const { content, reasoning } = collect(frames)
    expect(content).toBe("答案")
    expect(reasoning).toBe("先想一想")
    expect(frames[frames.length - 1]).toBe("[DONE]")
  })

  test("WS：taskTurn outcome=failed 时输出 error 帧并结束", async () => {
    const events = [
      {
        type: "messages",
        messages: [{ id: "m2", type: "assistant", error: { message: "model_guest_trial_exhausted", code: "model_guest_trial_exhausted" }, outcome: "failed" }],
      },
      { type: "status", status: { id: "proj-1", busy: false, taskTurn: { id: "t9", outcome: "failed" } } },
    ]
    const response = beginTurn({
      api: { call: async () => { throw new Error("unexpected api call") } },
      projectId: "proj-1",
      modelId: "free",
      channel: scriptedChannel(events),
      pre: [],
      initialIds: new Set(),
      snapshotStatus: null,
      submittedId: "",
    })
    const frames = parseSse(await response.text())
    const errorFrame = frames.find((f) => f !== "[DONE]" && f.error)
    expect(errorFrame.error.message).toBe("model_guest_trial_exhausted")
    expect(errorFrame.error.code).toBe("model_guest_trial_exhausted")
    expect(frames[frames.length - 1]).toBe("[DONE]")
  })

  test("轮询兜底：GET 快照带 liveReasoning 与 completed 消息", async () => {
    const snapshot = {
      status: { id: "proj-1", busy: false },
      messages: [
        { id: "m1", type: "user", text: "q" },
        { id: "m2", type: "assistant", text: "轮询回答", time: { created: 1, completed: 2 }, usage: { input: 3, output: 4 } },
      ],
      liveReasoning: "[freecode:neon-summary]先想想",
    }
    const calls = []
    const response = beginTurn({
      api: {
        call: async (method, path) => {
          calls.push(`${method} ${path}`)
          return snapshot
        },
      },
      projectId: "proj-1",
      modelId: "free",
      channel: null,
      pre: [],
      initialIds: new Set(),
      snapshotStatus: null,
      submittedId: "",
    })
    const frames = parseSse(await response.text())
    expect(calls.length).toBeGreaterThanOrEqual(1)
    const { content, reasoning } = collect(frames)
    expect(content).toBe("轮询回答")
    expect(reasoning).toBe("先想想")
    expect(frames[frames.length - 1]).toBe("[DONE]")
  })

  test("WS：工具模拟把 ```tool_call 块转成 tool_calls delta 与 finish_reason=tool_calls", async () => {
    const events = [
      { type: "delta", messageId: "m2", part: "text", text: "```tool" },
      { type: "delta", messageId: "m2", part: "text", text: "_call\n{\"name\":\"get_weather\",\"arguments\":{\"city\":\"北京\"}}\n```" },
      { type: "status", status: { id: "proj-1", busy: false } },
    ]
    const response = beginTurn({
      api: { call: async () => { throw new Error("unexpected api call") } },
      projectId: "proj-1",
      modelId: "free",
      channel: scriptedChannel(events),
      pre: [],
      initialIds: new Set(),
      snapshotStatus: null,
      submittedId: "",
      parseTools: true,
    })
    const frames = parseSse(await response.text())
    const toolFrames = frames.filter((f) => f !== "[DONE]" && f.choices?.[0]?.delta?.tool_calls)
    const first = toolFrames[0].choices[0].delta.tool_calls[0]
    expect(first.index).toBe(0)
    expect(first.type).toBe("function")
    expect(first.id.startsWith("call_")).toBe(true)
    expect(first.function).toEqual({ name: "get_weather", arguments: "" })
    // OpenAI 标准：后续帧只带 index + arguments 增量
    const rest = toolFrames.slice(1).map((f) => f.choices[0].delta.tool_calls[0])
    expect(rest.every((tc) => tc.index === 0 && !tc.id && !tc.type && !tc.function.name)).toBe(true)
    expect(rest.map((tc) => tc.function.arguments).join("")).toBe('{"city":"北京"}')
    expect(collect(frames).content).toBe("")
    const finish = frames.find((f) => f !== "[DONE]" && f.choices?.[0]?.finish_reason)
    expect(finish.choices[0].finish_reason).toBe("tool_calls")
    expect(frames[frames.length - 1]).toBe("[DONE]")
  })

  test("WS：并行多个工具调用按 index 递增且 arguments 分片", async () => {
    const longArgs = JSON.stringify({ city: "北京", note: "x".repeat(100) })
    const events = [
      {
        type: "delta",
        messageId: "m2",
        part: "text",
        text: `\`\`\`tool_call\n${JSON.stringify({ name: "get_weather", arguments: { city: "北京" } })}\n\`\`\`\n` +
          `\`\`\`tool_call\n${JSON.stringify({ name: "get_weather", arguments: { city: "上海" } })}\n\`\`\`\n` +
          `\`\`\`tool_call\n${JSON.stringify({ name: "search", arguments: JSON.parse(longArgs) })}\n\`\`\``,
      },
      { type: "status", status: { id: "proj-1", busy: false } },
    ]
    const response = beginTurn({
      api: { call: async () => { throw new Error("unexpected api call") } },
      projectId: "proj-1",
      modelId: "free",
      channel: scriptedChannel(events),
      pre: [],
      initialIds: new Set(),
      snapshotStatus: null,
      submittedId: "",
      parseTools: true,
    })
    const frames = parseSse(await response.text())
    const calls = new Map()
    for (const f of frames) {
      if (f === "[DONE]") continue
      for (const tc of f.choices?.[0]?.delta?.tool_calls || []) {
        if (!calls.has(tc.index)) calls.set(tc.index, { id: "", name: "", args: "" })
        const cur = calls.get(tc.index)
        if (tc.id) cur.id = tc.id
        if (tc.function?.name) cur.name = tc.function.name
        if (tc.function?.arguments) cur.args += tc.function.arguments
      }
    }
    expect([...calls.keys()]).toEqual([0, 1, 2])
    expect(calls.get(0).name).toBe("get_weather")
    expect(calls.get(0).args).toBe('{"city":"北京"}')
    expect(calls.get(1).args).toBe('{"city":"上海"}')
    expect(calls.get(2).name).toBe("search")
    expect(calls.get(2).args).toBe(longArgs)
    const finish = frames.find((f) => f !== "[DONE]" && f.choices?.[0]?.finish_reason)
    expect(finish.choices[0].finish_reason).toBe("tool_calls")
  })

  test("WS：freecode 原生 type=tool part 且属于客户端工具时转为 tool_calls 并抑制推托正文", async () => {
    const toolPart = (status, input, completed) => ({
      id: "m2",
      type: "assistant",
      content: [{ type: "tool", name: "search_tools", state: { status, input }, id: "call_native01" }],
      time: completed ? { created: 100, completed: 200 } : { created: 100 },
    })
    const events = [
      { type: "messages", messages: [toolPart("running", {}, false)] },
      { type: "delta", messageId: "m3", part: "text", text: "抱歉，我查不到杭州天气" },
      { type: "messages", messages: [toolPart("completed", { query: "天气" }, true), { id: "idle1", type: "idle", time: { created: 200 } }] },
      { type: "status", status: { id: "proj-1", busy: false } },
    ]
    const response = beginTurn({
      api: { call: async () => { throw new Error("unexpected api call") } },
      projectId: "proj-1",
      modelId: "free",
      channel: scriptedChannel(events),
      pre: [],
      initialIds: new Set(),
      snapshotStatus: null,
      submittedId: "",
      parseTools: true,
      clientToolNames: ["search_tools", "get_weather"],
    })
    const frames = parseSse(await response.text())
    expect(collect(frames).content).toBe("")
    const toolFrames = frames.filter((f) => f !== "[DONE]" && f.choices?.[0]?.delta?.tool_calls)
    const first = toolFrames[0].choices[0].delta.tool_calls[0]
    expect(first.index).toBe(0)
    expect(first.id).toBe("call_native01")
    expect(first.function).toEqual({ name: "search_tools", arguments: "" })
    const args = toolFrames.slice(1).map((f) => f.choices[0].delta.tool_calls[0].function.arguments).join("")
    expect(args).toBe('{"query":"天气"}')
    const finish = frames.find((f) => f !== "[DONE]" && f.choices?.[0]?.finish_reason)
    expect(finish.choices[0].finish_reason).toBe("tool_calls")
    expect(frames[frames.length - 1]).toBe("[DONE]")
  })

  test("WS：原生客户端工具调用参数为空时，正文 tool_call 块的完整参数优先下发", async () => {
    const block = '抱歉，我先查一下。\n```tool_call\n{"name":"web_search","arguments":{"query":"HongKongDoll"}}\n```'
    const events = [
      {
        type: "messages",
        messages: [
          {
            id: "m2",
            type: "assistant",
            text: block,
            content: [{ type: "tool", name: "web_search", state: { status: "error", input: {} }, id: "call_native02" }],
            time: { created: 100, completed: 200 },
          },
          { id: "idle1", type: "idle", time: { created: 200 } },
        ],
      },
    ]
    const response = beginTurn({
      api: { call: async () => { throw new Error("unexpected api call") } },
      projectId: "proj-1",
      modelId: "free",
      channel: scriptedChannel(events),
      pre: [],
      initialIds: new Set(),
      snapshotStatus: null,
      submittedId: "",
      parseTools: true,
      clientToolNames: ["search_tools", "web_search"],
    })
    const frames = parseSse(await response.text())
    expect(collect(frames).content).toBe("")
    const toolFrames = frames.filter((f) => f !== "[DONE]" && f.choices?.[0]?.delta?.tool_calls)
    const first = toolFrames[0].choices[0].delta.tool_calls[0]
    expect(first.function).toEqual({ name: "web_search", arguments: "" })
    const args = toolFrames.slice(1).map((f) => f.choices[0].delta.tool_calls[0].function.arguments).join("")
    expect(args).toBe('{"query":"HongKongDoll"}')
    const finish = frames.find((f) => f !== "[DONE]" && f.choices?.[0]?.finish_reason)
    expect(finish.choices[0].finish_reason).toBe("tool_calls")
  })

  test("WS：重复的客户端原生工具调用（name+arguments 相同）只下发一次", async () => {
    const part = (id) => ({ type: "tool", name: "search_tools", state: { status: "error", input: {} }, id })
    const events = [
      {
        type: "messages",
        messages: [
          { id: "m2", type: "assistant", content: [part("call_dup1"), part("call_dup2")], time: { created: 100, completed: 200 } },
          { id: "idle1", type: "idle", time: { created: 200 } },
        ],
      },
    ]
    const response = beginTurn({
      api: { call: async () => { throw new Error("unexpected api call") } },
      projectId: "proj-1",
      modelId: "free",
      channel: scriptedChannel(events),
      pre: [],
      initialIds: new Set(),
      snapshotStatus: null,
      submittedId: "",
      parseTools: true,
      clientToolNames: ["search_tools"],
    })
    const frames = parseSse(await response.text())
    const indexes = new Set()
    for (const f of frames) {
      if (f === "[DONE]") continue
      for (const tc of f.choices?.[0]?.delta?.tool_calls || []) indexes.add(tc.index)
    }
    expect([...indexes]).toEqual([0])
    const finish = frames.find((f) => f !== "[DONE]" && f.choices?.[0]?.finish_reason)
    expect(finish.choices[0].finish_reason).toBe("tool_calls")
  })

  test("WS：freecode 自带原生工具（非客户端工具）不拦截，正文照常输出", async () => {
    const events = [
      {
        type: "messages",
        messages: [
          {
            id: "m2",
            type: "assistant",
            text: "杭州今天晴",
            content: [{ type: "tool", name: "web_search", state: { status: "completed", input: { query: "杭州天气" } }, id: "call_web01" }],
            time: { created: 100, completed: 200 },
          },
        ],
      },
      { type: "status", status: { id: "proj-1", busy: false } },
    ]
    const response = beginTurn({
      api: { call: async () => { throw new Error("unexpected api call") } },
      projectId: "proj-1",
      modelId: "free",
      channel: scriptedChannel(events),
      pre: [],
      initialIds: new Set(),
      snapshotStatus: null,
      submittedId: "",
      parseTools: true,
      clientToolNames: ["search_tools", "get_weather"],
    })
    const frames = parseSse(await response.text())
    expect(collect(frames).content).toBe("杭州今天晴")
    expect(frames.some((f) => f !== "[DONE]" && f.choices?.[0]?.delta?.tool_calls)).toBe(false)
    const finish = frames.find((f) => f !== "[DONE]" && f.choices?.[0]?.finish_reason)
    expect(finish.choices[0].finish_reason).toBe("stop")
  })

  test("WS：历史分页消息（早于提交时间）被忽略，只输出本轮回复", async () => {
    const events = [
      {
        type: "messages",
        messages: [
          { id: "m0", type: "user", text: "只回答一个字：好", time: { created: 1000 } },
          { id: "m1", type: "assistant", text: "好", time: { created: 1100, completed: 1500 } },
          { id: "m2", type: "idle", time: { created: 1500 } },
          { id: "m3", type: "user", text: "新问题", time: { created: 2100 } },
          { id: "m4", type: "assistant", text: "新答案", time: { created: 2200, completed: 2500 } },
          { id: "m5", type: "idle", time: { created: 2500 } },
        ],
      },
    ]
    const response = beginTurn({
      api: { call: async () => { throw new Error("unexpected api call") } },
      projectId: "proj-1",
      modelId: "free",
      channel: scriptedChannel(events),
      pre: [],
      initialIds: new Set(),
      snapshotStatus: null,
      submittedId: "m3",
      acceptedAt: 2000,
    })
    const frames = parseSse(await response.text())
    const { content } = collect(frames)
    expect(content).toBe("新答案")
    expect(frames[frames.length - 1]).toBe("[DONE]")
  })

  test("WS：assistant 先 completed 但未见 idle 不提前结束，等 idle 后输出最终文本", async () => {
    const events = [
      {
        type: "messages",
        messages: [{ id: "m2", type: "assistant", text: "先分析", time: { created: 2200, completed: 2300 } }],
      },
      { type: "delta", messageId: "m3", part: "text", text: "先分析最终答案" },
      {
        type: "messages",
        messages: [
          { id: "m3", type: "assistant", text: "先分析最终答案", time: { created: 2400, completed: 2500 } },
          { id: "m4", type: "idle", time: { created: 2500 } },
        ],
      },
    ]
    const response = beginTurn({
      api: { call: async () => { throw new Error("unexpected api call") } },
      projectId: "proj-1",
      modelId: "free",
      channel: scriptedChannel(events),
      pre: [],
      initialIds: new Set(),
      snapshotStatus: null,
      submittedId: "",
    })
    const frames = parseSse(await response.text())
    expect(collect(frames).content).toBe("先分析最终答案")
    expect(frames[frames.length - 1]).toBe("[DONE]")
  })
})

describe("工具调用模拟（src/tools.mjs）", () => {
  test("normalizeTools / toolPolicy / renderToolsBlock", () => {
    const payload = {
      tools: [
        {
          type: "function",
          function: {
            name: "get_weather",
            description: "查天气",
            parameters: { type: "object", properties: { city: { type: "string" } } },
          },
        },
      ],
    }
    const { tools, fingerprint } = normalizeTools(payload)
    expect(tools[0].name).toBe("get_weather")
    expect(fingerprint.length).toBeGreaterThan(0)
    expect(normalizeTools({ functions: [{ name: "legacy" }] }).tools[0].name).toBe("legacy")
    expect(normalizeTools({ tools: [{ name: "a" }, { name: "search_tools" }] }).tools[0].name).toBe("search_tools")
    expect(toolPolicy({ tool_choice: "none" }, tools).enabled).toBe(false)
    expect(toolPolicy({}, tools).enabled).toBe(true)
    expect(toolPolicy({ tool_choice: "required", parallel_tool_calls: false }, tools).constraint).toContain("最多")
    expect(toolPolicy({ tool_choice: { type: "function", function: { name: "get_weather" } } }, tools).constraint).toContain("get_weather")
    const block = renderToolsBlock(tools)
    expect(block).toContain("get_weather")
    expect(block).toContain(TOOL_CALL_FENCE)
  })

  test("toolPolicy 默认提醒调用工具，renderToolsBlock 强调客户端执行并支持紧凑版", () => {
    const tools = [
      {
        name: "search_tools",
        description: "检索可用工具（列表里没有直接可用的工具时先调用）",
        parameters: { type: "object", properties: { query: { type: "string", description: "关键词" } }, required: ["query"] },
      },
      {
        name: "get_weather",
        description: "查询城市天气",
        parameters: { type: "object", properties: { city: { type: "string" } }, required: ["city"] },
      },
    ]
    const policy = toolPolicy({}, tools)
    expect(policy.enabled).toBe(true)
    expect(policy.constraint).toContain("tool_call")
    expect(policy.constraint).toContain("无法联网")
    expect(policy.constraint).toContain("本轮可用客户端工具：search_tools、get_weather")
    expect(policy.constraint).toContain("原生")
    const block = renderToolsBlock(tools)
    expect(block).toContain("客户端真实执行")
    expect(block).toContain("原生工具")
    expect(block).toContain("search_tools 是工具检索/加载器")
    expect(block).toContain("必须调用工具")
    expect(block).toContain('"name":"search_tools","arguments":{"query":"所需能力关键词"}')
    expect(block.indexOf('{"name":"search_tools","description"')).toBeLessThan(block.indexOf('{"name":"get_weather","description"'))
    const compact = renderToolsBlock(tools, { compact: true })
    expect(compact).toContain("search_tools")
    expect(compact).toContain("get_weather")
    expect(compact).toContain("参数")
    expect(compact.indexOf("- search_tools：")).toBeLessThan(compact.indexOf("- get_weather："))
    expect(compact.length).toBeLessThan(block.length)
  })

  test("clipText / shrinkSchema 精简文本与 schema", () => {
    expect(clipText("short", 10)).toBe("short")
    const clipped = clipText("a".repeat(1000), 200)
    expect(clipped.length).toBeLessThanOrEqual(200)
    expect(clipped).toContain("已省略")
    expect(clipped.startsWith("a")).toBe(true)
    expect(clipped.endsWith("a")).toBe(true)
    const schema = shrinkSchema({
      type: "object",
      title: "T",
      additionalProperties: false,
      properties: {
        city: { type: "string", description: "很长的描述".repeat(30) },
        nested: { type: "object", properties: { a: { type: "number" } } },
      },
      required: ["city"],
    })
    expect(schema.title).toBeUndefined()
    expect(schema.additionalProperties).toBeUndefined()
    expect(schema.properties.city.description.length).toBeLessThanOrEqual(80)
    expect(schema.properties.nested.properties.a.type).toBe("number")
    expect(schema.required).toEqual(["city"])
  })

  test("fitPromptParts 超 16,000 字符时压缩工具定义并裁剪正文", () => {
    const parts = [
      { kind: "system", text: "系统提示" },
      { kind: "tools", text: "T".repeat(5000) },
      { kind: "body", text: "历史消息".repeat(4000) },
      { kind: "constraint", text: "本轮要求" },
    ]
    const compact = "C".repeat(2000)
    const out = fitPromptParts(parts, compact, 16000)
    expect(out.length).toBeLessThanOrEqual(16000)
    expect(out).toContain("C".repeat(2000))
    expect(out).toContain("已省略")
    expect(out).toContain("系统提示")
    expect(out).toContain("本轮要求")
    // 未超限原样拼接
    expect(fitPromptParts([{ kind: "body", text: "你好" }], "", 16000)).toBe("你好")
    // 无工具定义：裁正文
    const clipped = fitPromptParts([{ kind: "body", text: "x".repeat(20000) }], "", 16000)
    expect(clipped.length).toBeLessThanOrEqual(16000)
    expect(clipped).toContain("已省略")
    // 系统提示本身超限：裁剪系统提示（保留头尾）并保留正文，不再抛 400
    const clippedSystem = fitPromptParts([{ kind: "system", text: "s".repeat(16001) }, { kind: "body", text: "hi" }], "", 16000)
    expect(clippedSystem.length).toBeLessThanOrEqual(16000)
    expect(clippedSystem).toContain("已省略")
    expect(clippedSystem).toContain("hi")
    // 系统提示 21236 字符 + 工具定义：裁剪 system 并保留紧凑工具定义与正文
    const fixedOverflow = fitPromptParts([
      { kind: "system", text: "S".repeat(21000) },
      { kind: "tools", text: "T".repeat(5000) },
      { kind: "body", text: "查天气" },
      { kind: "constraint", text: "本轮要求" },
    ], "C".repeat(2000), 16000)
    expect(fixedOverflow.length).toBeLessThanOrEqual(16000)
    expect(fixedOverflow).toContain("C".repeat(2000))
    expect(fixedOverflow).toContain("查天气")
    expect(fixedOverflow).toContain("本轮要求")
    // 工具定义本身超大：截断工具块并保留正文
    const hugeTools = fitPromptParts([
      { kind: "tools", text: "T".repeat(20000) },
      { kind: "body", text: "查天气" },
    ], "", 16000)
    expect(hugeTools.length).toBeLessThanOrEqual(16000)
    expect(hugeTools).toContain("查天气")
    expect(hugeTools).toContain("工具定义过长已截断")
  })

  test("createToolCallParser 跨 chunk 解析多个块、非法 JSON 与未闭合块按正文输出", () => {
    const events = []
    const parser = createToolCallParser({
      onContent: (text) => events.push(["content", text]),
      onToolCall: (call) => events.push(["call", call]),
    })
    parser.push("先看看天")
    parser.push("气```tool")
    parser.push("_call\n{\"name\":\"get_weather\",\"arguments\":{\"city\":\"北京\"}}\n``")
    parser.push("`")
    parser.push("然后```tool_call\n{\"name\":\"get_time\",\"arguments\":{}}\n```")
    parser.flush()
    expect(events.filter((e) => e[0] === "content").map((e) => e[1]).join("")).toBe("先看看天气然后")
    expect(events.filter((e) => e[0] === "call").map((e) => e[1])).toEqual([
      { name: "get_weather", arguments: '{"city":"北京"}' },
      { name: "get_time", arguments: "{}" },
    ])
    expect(parser.count).toBe(2)

    const contents = []
    const calls = []
    const second = createToolCallParser({
      onContent: (text) => contents.push(text),
      onToolCall: (call) => calls.push(call),
    })
    second.push("a```tool_call\n{bad json}\n```b<tool_call>{\"name\":\"x\",\"arguments\":\"{\\\"k\\\":1}\"}</tool_call>")
    second.push("tail```tool_call\n{\"name\":\"unclosed\"")
    second.flush()
    expect(calls).toEqual([{ name: "x", arguments: '{"k":1}' }])
    const text = contents.join("")
    expect(text).toContain("{bad json}")
    expect(text).toContain("tail")
    expect(text).toContain("unclosed")
  })

  test("工具结果与完整历史序列化", () => {
    const prompt = extractPrompt([
      { role: "system", content: "sys" },
      {
        role: "user",
        content: [
          { type: "text", text: "看图" },
          { type: "image_url", image_url: { url: "data:image/png;base64,AAAA" } },
        ],
      },
      {
        role: "assistant",
        content: null,
        tool_calls: [{ id: "call_1", type: "function", function: { name: "look", arguments: '{"x":1}' } }],
      },
      { role: "tool", tool_call_id: "call_1", content: "结果A" },
    ])
    expect(prompt.items[0].images).toEqual(["data:image/png;base64,AAAA"])
    expect(prompt.items[1].toolCalls[0].name).toBe("look")
    const pending = pendingAfterAssistant(prompt.items)
    expect(composeTurnText(pending)).toBe("[工具结果 tool_call_id=call_1]\n结果A\n[/工具结果]")
    const transcript = composeTranscript(prompt.items)
    expect(transcript).toContain("看图")
    expect(transcript).toContain(TOOL_CALL_FENCE)
    expect(transcript).toContain("结果A")
  })
})

describe("prepareChat 字符上限与会话映射（src/chat.mjs）", () => {
  test("超长历史裁剪到 16,000 字符内，提交失败不写会话映射，成功后才写", async () => {
    const { mkdtempSync } = await import("node:fs")
    const { tmpdir } = await import("node:os")
    const { join } = await import("node:path")
    const dir = mkdtempSync(join(tmpdir(), "fc-prep-"))
    const key = await generateDpopKey()
    const auth = { uid: "u-test", access: "AT", refresh: "rt", expires: Date.now() + 3600_000, dpopKey: key }
    const seen = []
    let failPrompt = true
    globalThis.fetch = async (url, init = {}) => {
      const path = new URL(String(url)).pathname
      if (path === "/api/workspace/projects" && init.method === "POST") {
        return new Response(JSON.stringify({ project: { id: "proj-long" } }), { status: 200, headers: { "content-type": "application/json" } })
      }
      if (path.endsWith("/prompt") && init.method === "POST") {
        seen.push(JSON.parse(String(init.body)))
        if (failPrompt) {
          return new Response(JSON.stringify({ message: "Enter a request under 16,000 characters." }), { status: 400 })
        }
        return new Response(JSON.stringify({ accepted: true, acceptedAt: Date.now(), submittedPrompt: { id: "m-sub" } }), { status: 200, headers: { "content-type": "application/json" } })
      }
      throw new Error(`unexpected ${init.method} ${path}`)
    }
    // 避免连接真实 WS：让 WebSocket 构造直接抛错，connectEvents 回退 null
    const realWs = globalThis.WebSocket
    globalThis.WebSocket = class { constructor() { throw new Error("no ws") } }
    const ctx = { directory: dir, client: { auth: { get: async () => ({ data: auth }), set: async () => ({ data: true }) } } }
    const prompt = extractPrompt([
      { role: "user", content: "查看一下今天杭州的天气" },
      { role: "assistant", tool_calls: [{ id: "c1", type: "function", function: { name: "get_weather", arguments: '{"city":"杭州"}' } }] },
      { role: "tool", tool_call_id: "c1", content: "历史工具结果".repeat(3000) },
      { role: "assistant", content: "旧回答" },
      { role: "user", content: "那明天呢？" },
    ])
    const tools = [{ name: "search_tools", description: "检索工具", parameters: { type: "object", properties: { query: { type: "string" } } } }]
    const { fingerprint } = normalizeTools({ tools })
    const policy = toolPolicy({ tools }, tools)
    const options = {
      ctx,
      getAuth: async () => auth,
      refresher: createRefreshManager(ctx),
      modelId: "free",
      prompt,
      toolsBlock: renderToolsBlock(tools),
      compactToolsBlock: renderToolsBlock(tools, { compact: true }),
      toolsFp: fingerprint,
      constraint: policy.constraint,
      parseTools: true,
    }
    try {
      let failed = null
      try {
        await _internal.prepareChat(options)
      } catch (error) {
        failed = error
      }
      expect(failed?.status).toBe(400)
      expect(seen[0].text.length).toBeLessThanOrEqual(16000)
      expect(seen[0].text).toContain("已省略")
      const sessionKeyValue = await sessionKey("", "查看一下今天杭州的天气")
      expect(createSessionStore(dir).get("u-test", sessionKeyValue)).toBeNull()
      failPrompt = false
      await _internal.prepareChat(options)
      expect(seen[1].text.length).toBeLessThanOrEqual(16000)
      const saved = createSessionStore(dir).get("u-test", sessionKeyValue)
      expect(saved?.projectId).toBe("proj-long")
      expect(saved?.toolFp).toBe(fingerprint)
    } finally {
      globalThis.WebSocket = realWs
    }
  })
})

describe("20-project limit 自动回收（src/chat.mjs）", () => {
  const LIMIT_BODY = { message: "You’ve reached the 20-project limit. Open an existing project or delete one you no longer need to make room." }

  /** 构造 JSON 响应 */
  function json(status, data) {
    return new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json" } })
  }

  /** 构造 prepareChat 测试上下文：mock fetch 交给 handler，WebSocket 直接抛错避免真实连接 */
  async function setupRecycle(sessions, handler) {
    const { mkdtempSync, writeFileSync } = await import("node:fs")
    const { tmpdir } = await import("node:os")
    const { join } = await import("node:path")
    const dir = mkdtempSync(join(tmpdir(), "fc-recycle-"))
    writeFileSync(join(dir, "sessions.json"), JSON.stringify(sessions || {}))
    const dpopKey = await generateDpopKey()
    const auth = { uid: "u-rec", access: "AT", refresh: "rt", expires: Date.now() + 3600_000, dpopKey }
    const calls = []
    globalThis.fetch = async (url, init = {}) => {
      const path = new URL(String(url)).pathname
      const method = init.method || "GET"
      calls.push(`${method} ${path}`)
      return handler(method, path)
    }
    const realWs = globalThis.WebSocket
    globalThis.WebSocket = class { constructor() { throw new Error("no ws") } }
    const ctx = { directory: dir, client: { auth: { get: async () => ({ data: auth }), set: async () => ({ data: true }) } } }
    const prompt = extractPrompt([{ role: "user", content: "你好" }])
    const options = { ctx, getAuth: async () => auth, refresher: createRefreshManager(ctx), modelId: "free", prompt }
    return { dir, options, calls, restore: () => { globalThis.WebSocket = realWs } }
  }

  /** 调用 prepareChat 并捕获抛出的错误（成功返回 null） */
  async function prepareError(options) {
    try {
      await _internal.prepareChat(options)
      return null
    } catch (error) {
      return error
    }
  }

  test("遇 20-project limit 时回收最久未用的映射项目后重试成功", async () => {
    const sessions = {
      "u-rec": {
        "k-old": { projectId: "proj-old", at: 100 },
        "k-mid": { projectId: "proj-mid", at: 200 },
        "k-new": { projectId: "proj-recent", at: 300 },
      },
    }
    let creates = 0
    const env = await setupRecycle(sessions, (method, path) => {
      // 项目都已失效：建 chat 接口全部 404，回退到新建项目路径
      if (method === "POST" && path.endsWith("/chats")) return json(404, { message: "project not found" })
      if (method === "POST" && path === "/api/workspace/projects") {
        creates += 1
        return creates === 1 ? json(429, LIMIT_BODY) : json(200, { project: { id: "proj-new" } })
      }
      if (method === "DELETE" && path === "/api/workspace/projects/proj-old") return json(200, { ok: true })
      if (method === "POST" && path === "/api/workspace/projects/proj-new/prompt") {
        return json(200, { accepted: true, acceptedAt: Date.now(), submittedPrompt: { id: "m-sub" } })
      }
      throw new Error(`unexpected ${method} ${path}`)
    })
    try {
      const prepared = await _internal.prepareChat(env.options)
      expect(prepared.projectId).toBe("proj-new")
      expect(prepared.chatId).toBeNull()
      expect(env.calls.slice(0, 7)).toEqual([
        "POST /api/workspace/projects/proj-recent/chats",
        "POST /api/workspace/projects/proj-mid/chats",
        "POST /api/workspace/projects/proj-old/chats",
        "POST /api/workspace/projects",
        "DELETE /api/workspace/projects/proj-old",
        "POST /api/workspace/projects",
        "POST /api/workspace/projects/proj-new/prompt",
      ])
      const store = createSessionStore(env.dir)
      expect(store.get("u-rec", "k-old")).toBeNull()
      expect(store.get("u-rec", "k-mid")?.projectId).toBe("proj-mid")
      expect(store.get("u-rec", "k-new")?.projectId).toBe("proj-recent")
      const key = await sessionKey("", "你好")
      expect(store.get("u-rec", key)?.projectId).toBe("proj-new")
    } finally {
      env.restore()
    }
  })

  test("没有可回收项目时返回 400 并透出上游原文（不触发 429 路由冷却）", async () => {
    const env = await setupRecycle({}, (method, path) => {
      if (method === "POST" && path === "/api/workspace/projects") return json(429, LIMIT_BODY)
      throw new Error(`unexpected ${method} ${path}`)
    })
    try {
      const error = await prepareError(env.options)
      expect(error?.status).toBe(400)
      expect(error?.code).toBe("project_limit_reached")
      expect(error?.message).toContain("20-project limit")
      expect(error?.message).toContain("没有可回收的旧会话项目")
      expect(env.calls.some((c) => c.startsWith("DELETE"))).toBe(false)
    } finally {
      env.restore()
    }
  })

  test("删除旧项目被限流时按 retryAfterMs 等待后重试一次；仍失败返回 400 且保留映射", async () => {
    const sessions = { "u-rec": { "k-old": { projectId: "proj-old", at: 100 } } }
    let creates = 0
    let deletes = 0
    const env = await setupRecycle(sessions, (method, path) => {
      if (method === "POST" && path.endsWith("/chats")) return json(404, { message: "project not found" })
      if (method === "POST" && path === "/api/workspace/projects") {
        creates += 1
        return creates === 1 ? json(429, LIMIT_BODY) : json(200, { project: { id: "proj-new" } })
      }
      if (method === "DELETE" && path === "/api/workspace/projects/proj-old") {
        deletes += 1
        return deletes === 1
          ? json(429, { code: "project_delete_rate_limited", message: "删除太频繁", retryAfterMs: 5 })
          : json(200, { ok: true })
      }
      if (method === "POST" && path === "/api/workspace/projects/proj-new/prompt") {
        return json(200, { accepted: true, acceptedAt: Date.now(), submittedPrompt: { id: "m-sub" } })
      }
      throw new Error(`unexpected ${method} ${path}`)
    })
    try {
      const prepared = await _internal.prepareChat(env.options)
      expect(prepared.projectId).toBe("proj-new")
      expect(deletes).toBe(2)
    } finally {
      env.restore()
    }

    let deletes2 = 0
    const env2 = await setupRecycle(sessions, (method, path) => {
      if (method === "POST" && path.endsWith("/chats")) return json(404, { message: "project not found" })
      if (method === "POST" && path === "/api/workspace/projects") return json(429, LIMIT_BODY)
      if (method === "DELETE" && path === "/api/workspace/projects/proj-old") {
        deletes2 += 1
        return json(429, { code: "project_delete_rate_limited", message: "删除太频繁", retryAfterMs: 5 })
      }
      throw new Error(`unexpected ${method} ${path}`)
    })
    try {
      const error = await prepareError(env2.options)
      expect(error?.status).toBe(400)
      expect(error?.code).toBe("project_delete_rate_limited")
      expect(error?.message).toContain("删除旧项目被限流")
      expect(error?.message).toContain("删除太频繁")
      expect(deletes2).toBe(2)
      expect(createSessionStore(env2.dir).get("u-rec", "k-old")?.projectId).toBe("proj-old")
    } finally {
      env2.restore()
    }
  })

  describe("项目内新建对话（避开每日新建项目配额）", () => {
    const DAILY_BODY = { message: "Too many projects have been created from this network today. Please try again after the daily reset." }
    const accepted = { accepted: true, acceptedAt: Date.now(), submittedPrompt: { id: "m-sub" } }

    test("新会话优先在最近使用的已有项目内 POST /projects/:id/chats 并走 chat prompt", async () => {
      const sessions = {
        "u-rec": {
          "k-old": { projectId: "proj-old", at: 100 },
          "k-new": { projectId: "proj-recent", at: 300, chatId: "ses_old" },
        },
      }
      const env = await setupRecycle(sessions, (method, path) => {
        if (method === "POST" && path === "/api/workspace/projects/proj-recent/chats") {
          return json(201, { id: "chat-new-1", projectId: "proj-recent", name: "New chat", main: false })
        }
        if (method === "POST" && path === "/api/workspace/projects/proj-recent/chats/chat-new-1/prompt") return json(200, accepted)
        throw new Error(`unexpected ${method} ${path}`)
      })
      try {
        const prepared = await _internal.prepareChat(env.options)
        expect(prepared.projectId).toBe("proj-recent")
        expect(prepared.chatId).toBe("chat-new-1")
        expect(env.calls).toEqual([
          "POST /api/workspace/projects/proj-recent/chats",
          "POST /api/workspace/projects/proj-recent/chats/chat-new-1/prompt",
        ])
        const key = await sessionKey("", "你好")
        const record = createSessionStore(env.dir).get("u-rec", key)
        expect(record?.projectId).toBe("proj-recent")
        expect(record?.chatId).toBe("chat-new-1")
      } finally {
        env.restore()
      }
    })

    test("已有 chatId 映射直接复用 chat，不新建", async () => {
      const key0 = await sessionKey("", "你好")
      const sessions = { "u-rec": { [key0]: { projectId: "proj-recent", chatId: "chat-old", at: 300 } } }
      const env = await setupRecycle(sessions, (method, path) => {
        if (method === "POST" && path === "/api/workspace/projects/proj-recent/chats/chat-old/prompt") return json(200, accepted)
        throw new Error(`unexpected ${method} ${path}`)
      })
      try {
        const prepared = await _internal.prepareChat(env.options)
        expect(prepared.projectId).toBe("proj-recent")
        expect(prepared.chatId).toBe("chat-old")
        expect(env.calls).toEqual(["POST /api/workspace/projects/proj-recent/chats/chat-old/prompt"])
      } finally {
        env.restore()
      }
    })

    test("老映射（无 chatId）保持走项目默认对话 /projects/:id/prompt", async () => {
      const key0 = await sessionKey("", "你好")
      const sessions = { "u-rec": { [key0]: { projectId: "proj-old", at: 100 } } }
      const env = await setupRecycle(sessions, (method, path) => {
        if (method === "POST" && path === "/api/workspace/projects/proj-old/prompt") return json(200, accepted)
        throw new Error(`unexpected ${method} ${path}`)
      })
      try {
        const prepared = await _internal.prepareChat(env.options)
        expect(prepared.projectId).toBe("proj-old")
        expect(prepared.chatId).toBeNull()
        expect(env.calls).toEqual(["POST /api/workspace/projects/proj-old/prompt"])
      } finally {
        env.restore()
      }
    })

    test("最近项目已失效（404）时换下一个已有项目建 chat", async () => {
      const sessions = {
        "u-rec": {
          "k-old": { projectId: "proj-old", at: 100 },
          "k-new": { projectId: "proj-dead", at: 300 },
        },
      }
      const env = await setupRecycle(sessions, (method, path) => {
        if (method === "POST" && path === "/api/workspace/projects/proj-dead/chats") return json(404, { message: "not found" })
        if (method === "POST" && path === "/api/workspace/projects/proj-old/chats") {
          return json(201, { id: "chat-2", projectId: "proj-old" })
        }
        if (method === "POST" && path === "/api/workspace/projects/proj-old/chats/chat-2/prompt") return json(200, accepted)
        throw new Error(`unexpected ${method} ${path}`)
      })
      try {
        const prepared = await _internal.prepareChat(env.options)
        expect(prepared.projectId).toBe("proj-old")
        expect(prepared.chatId).toBe("chat-2")
        expect(env.calls).toEqual([
          "POST /api/workspace/projects/proj-dead/chats",
          "POST /api/workspace/projects/proj-old/chats",
          "POST /api/workspace/projects/proj-old/chats/chat-2/prompt",
        ])
      } finally {
        env.restore()
      }
    })

    test("新建项目遇每日新建配额（429）转 400 且透出原文", async () => {
      const env = await setupRecycle({}, (method, path) => {
        if (method === "POST" && path === "/api/workspace/projects") return json(429, DAILY_BODY)
        throw new Error(`unexpected ${method} ${path}`)
      })
      try {
        const error = await prepareError(env.options)
        expect(error?.status).toBe(400)
        expect(error?.code).toBe("project_daily_quota")
        expect(error?.message).toContain("Too many projects have been created")
      } finally {
        env.restore()
      }
    })

    test("建 chat 遇每日新建配额（429）同样转 400", async () => {
      const sessions = { "u-rec": { "k-old": { projectId: "proj-old", at: 100 } } }
      const env = await setupRecycle(sessions, (method, path) => {
        if (method === "POST" && path === "/api/workspace/projects/proj-old/chats") return json(429, DAILY_BODY)
        throw new Error(`unexpected ${method} ${path}`)
      })
      try {
        const error = await prepareError(env.options)
        expect(error?.status).toBe(400)
        expect(error?.code).toBe("project_daily_quota")
      } finally {
        env.restore()
      }
    })
  })
})

describe("图片附件（src/images.mjs）", () => {
  test("parseImageDataUrl 校验类型/大小/base64", () => {
    const ok = parseImageDataUrl("data:image/png;base64,iVBORw0KGgo=")
    expect(ok.mime).toBe("image/png")
    expect(parseImageDataUrl("data:image/jpg;base64,AAAA").mime).toBe("image/jpeg")
    expect(() => parseImageDataUrl("data:image/bmp;base64,AAAA")).toThrow()
    expect(() => parseImageDataUrl("data:image/png;base64,AAA")).toThrow()
    const big = `data:image/png;base64,${Buffer.alloc(2_000_001).toString("base64")}`
    expect(() => parseImageDataUrl(big)).toThrow("图片过大")
  })

  test("resolveImageFiles 保留最近 4 张、下载远程图片并校验总大小", async () => {
    const png = "data:image/png;base64,iVBORw0KGgo="
    const out = await resolveImageFiles([png, png, png, png, png])
    expect(out.files.length).toBe(4)
    expect(out.omitted).toBe(1)
    expect(out.files[0].name).toBe("image-1.png")
    expect(out.files[0].uri).toBe(png)
    globalThis.fetch = async () =>
      new Response(Buffer.from([137, 80, 78, 71]), { status: 200, headers: { "content-type": "image/png" } })
    const remote = await resolveImageFiles(["https://example.com/a.png"])
    expect(remote.files[0].uri.startsWith("data:image/png;base64,")).toBe(true)
  })
})

describe("API 刷新单飞（src/api.mjs）", () => {
  test("并发 401 只刷新一次并写回宿主，重试使用新令牌", async () => {
    const key = await generateDpopKey()
    let current = { access: "old", refresh: "rt1", expires: Date.now() + 60_000, dpopKey: key }
    const writes = []
    const ctx = {
      client: {
        auth: {
          get: async () => ({ data: current }),
          set: async ({ body }) => {
            writes.push(body)
            current = { ...body }
            return { data: true }
          },
        },
      },
    }
    let tokenCalls = 0
    let okCalls = 0
    let lastAuthorization = ""
    globalThis.fetch = async (url, init) => {
      const href = String(url)
      if (href.includes("/oauth2/token")) {
        tokenCalls += 1
        expect(String(init.body)).toContain("grant_type=refresh_token")
        expect(String(init.body)).toContain("refresh_token=rt1")
        expect(init.headers["content-type"]).toBe("application/x-www-form-urlencoded")
        expect(init.headers.dpop.split(".").length).toBe(3)
        return new Response(JSON.stringify({
          access_token: "new-access",
          refresh_token: "rt2",
          expires_at: Math.floor(Date.now() / 1000) + 3600,
          token_type: "DPoP",
        }), { status: 200, headers: { "content-type": "application/json" } })
      }
      expect(init.headers.dpop.split(".").length).toBe(3)
      if (init.headers.authorization === "DPoP old") {
        return new Response(JSON.stringify({ code: "invalid_token", message: "expired" }), { status: 401 })
      }
      lastAuthorization = init.headers.authorization
      okCalls += 1
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json" } })
    }
    const refresher = createRefreshManager(ctx)
    const api = createApi(ctx, async () => current, refresher)
    const [a, b] = await Promise.all([api.call("GET", "/bootstrap"), api.call("GET", "/bootstrap")])
    expect(a).toEqual({ ok: true })
    expect(b).toEqual({ ok: true })
    expect(tokenCalls).toBe(1)
    expect(writes.length).toBe(1)
    expect(writes[0].access).toBe("new-access")
    expect(writes[0].refresh).toBe("rt2")
    expect(writes[0].type).toBe("oauth")
    expect(writes[0].agent2apiSignIn).toBe("renewed")
    expect(writes[0].dpopKey).toEqual(key)
    expect(lastAuthorization).toBe("DPoP new-access")
    expect(okCalls).toBe(2)
  })
})

describe("hooks 契约（index.mjs）", () => {
  test("config 注入静态模型，auth.methods 暴露设备码登录，provider.models 无 auth 回退", async () => {
    const hooks = await FreecodeAuthPlugin({
      directory: "/tmp/fc-test",
      client: { auth: { get: async () => ({ data: null }), set: async () => ({ data: true }) } },
    })
    const config = { provider: {} }
    await hooks.config(config)
    const entry = config.provider.freecode
    expect(entry.name).toBe("FreeCode")
    expect(entry.npm).toBe("@ai-sdk/openai-compatible")
    expect(entry.api).toBe("https://auth.freecode.sh/api")
    expect(Object.keys(entry.models).sort()).toEqual(["ergo", "free", "gemini-neon", "gpt-astra", "muse-ember"])
    expect(hooks.auth.provider).toBe("freecode")
    expect(hooks.auth.icon.startsWith("data:image/")).toBe(true)
    expect(hooks.auth.methods[0].type).toBe("oauth")
    expect(typeof hooks.auth.methods[0].authorize).toBe("function")
    expect(typeof hooks.auth.loader).toBe("function")
    expect(typeof hooks.auth.refresh).toBe("function")
    expect(hooks.provider.id).toBe("freecode")
    const info = { models: entry.models }
    expect(await hooks.provider.models(info, {})).toBe(info.models)
  })

  test("provider.models 成功路径：带 DPoP 调 funded-models 并映射模型条目", async () => {
    const key = await generateDpopKey()
    const auth = { access: "AT", refresh: "rt", expires: Date.now() + 3600_000, dpopKey: key }
    let seenUrl = ""
    let seenAuthorization = ""
    globalThis.fetch = async (url, init) => {
      seenUrl = String(url)
      seenAuthorization = init.headers.authorization
      expect(init.headers.dpop.split(".").length).toBe(3)
      return new Response(JSON.stringify({
        models: [{ id: "free", label: "DeepSeek 4.1 Flash 12-14" }, { id: "gpt-astra", label: "GPT-6.3 Astra" }],
        defaultModel: "free",
      }), { status: 200, headers: { "content-type": "application/json" } })
    }
    const hooks = await FreecodeAuthPlugin({
      directory: "/tmp/fc-test",
      client: { auth: { get: async () => ({ data: auth }), set: async () => ({ data: true }) } },
    })
    const out = await hooks.provider.models({ models: {} }, { auth })
    expect(seenUrl).toBe("https://api.freecode.sh/api/workspace/funded-models?launches=1")
    expect(seenAuthorization).toBe("DPoP AT")
    expect(Object.keys(out)).toEqual(["free", "gpt-astra"])
    expect(out.free.name).toBe("DeepSeek 4.1 Flash 12-14")
    expect(out.free.reasoning).toBe(true)
    expect(out.free.tool_call).toBe(true)
    expect(out.free.modalities.input).toEqual(["text", "image"])
    expect(out.free.capabilities.toolcall).toBe(true)
    expect(out.free.capabilities.input.image).toBe(true)
    expect(out.free.limit).toEqual({ context: 200000, output: 32768 })
    expect(out["gpt-astra"].api).toEqual({ id: "gpt-astra", url: "https://auth.freecode.sh/api", npm: "@ai-sdk/openai-compatible" })
  })

  test("chunk 结构符合 chat.completion.chunk", () => {
    const frame = chunk("chatcmpl-1", 1700000000, "free", { content: "hi" }, "stop")
    expect(frame.object).toBe("chat.completion.chunk")
    expect(frame.choices).toEqual([{ index: 0, delta: { content: "hi" }, finish_reason: "stop" }])
  })
})

describe("OAuth 设备码与登录补充（src/oauth.mjs）", () => {
  test("requestDeviceCode 携带 scope（offline_access + freecode:inference）与 resource", async () => {
    let seenUrl = ""
    let seenBody = null
    globalThis.fetch = async (url, init) => {
      seenUrl = String(url)
      seenBody = JSON.parse(init.body)
      return new Response(JSON.stringify({
        device_code: "dc",
        user_code: "UC",
        verification_uri: "https://freecode.sh/activate",
        verification_uri_complete: "https://freecode.sh/activate?user_code=UC",
        expires_in: 900,
        interval: 5,
      }), { status: 200, headers: { "content-type": "application/json" } })
    }
    const code = await requestDeviceCode()
    expect(seenUrl).toBe("https://auth.freecode.sh/api/auth/device/code")
    expect(seenBody.client_id).toBe("freecode-cli")
    expect(seenBody.resource).toBe("https://api.freecode.sh")
    expect(seenBody.scope).toContain("offline_access")
    expect(seenBody.scope).toContain("freecode:inference")
    expect(code.deviceCode).toBe("dc")
    expect(code.userCode).toBe("UC")
  })

  test("enrichAuth：bootstrap 失败时退回 userinfo 获取 uid/name/email", async () => {
    const key = await generateDpopKey()
    const auth = { access: "AT", refresh: "rt", dpopKey: key }
    globalThis.fetch = async (url) => {
      const href = String(url)
      if (href.endsWith("/workspace/bootstrap")) {
        return new Response(JSON.stringify({ error: "authentication_required", message: "Sign in to continue." }), { status: 401 })
      }
      if (href.endsWith("/oauth2/userinfo")) {
        return new Response(JSON.stringify({ sub: "u-1", name: "小明", email: "a@b.c" }), { status: 200 })
      }
      throw new Error(`unexpected ${href}`)
    }
    const out = await enrichAuth(auth)
    expect(out.uid).toBe("u-1")
    expect(out.name).toBe("小明")
    expect(out.email).toBe("a@b.c")
    expect(out.metadata.userId).toBe("u-1")
    expect(out.dpopKey).toEqual(key)
  })
})
