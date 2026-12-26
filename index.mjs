/**
 * FreeCode Agent2API 脚本插件入口。
 * 提供：设备码浏览器登录（DPoP 绑定令牌）、自动刷新令牌、模型列表、chat 收发与思考返回。
 * 创建者：zhenghq
 */
import {
  API_BASE,
  MODEL_LIMITS,
  PROVIDER,
  PROVIDER_NAME,
  SDK,
  STATIC_MODELS,
} from "./src/constants.mjs"
import { generateDpopKey } from "./src/dpop.mjs"
import {
  completeAuth,
  enrichAuth,
  pollDeviceToken,
  requestDeviceCode,
} from "./src/oauth.mjs"
import { createApi, createRefreshManager } from "./src/api.mjs"
import { createChatFetch } from "./src/chat.mjs"
import { ICON } from "./src/icon.mjs"

/**
 * 构造一个模型定义（供 config.models 与 provider.models 共用）。
 * 参数 id: 模型 ID（freecode 的 fundedModel）；参数 label: 显示名；
 * 返回宿主可识别的模型对象。
 */
function modelEntry(id, label) {
  return {
    id,
    name: label || id,
    api: { id, url: API_BASE, npm: SDK },
    limit: { ...MODEL_LIMITS },
    tool_call: true,
    reasoning: true,
    modalities: { input: ["text", "image"], output: ["text"] },
    capabilities: { temperature: true, toolcall: true, reasoning: true, input: { text: true, image: true }, output: { text: true } },
  }
}

/**
 * 把静态兜底模型表转成宿主 models 映射（id → 模型对象）。
 * 返回对象 map。
 */
function staticModels() {
  const out = {}
  for (const model of STATIC_MODELS) out[model.id] = modelEntry(model.id, model.label)
  return out
}

/**
 * 插件工厂：A2P 脚本宿主加载模块后调用它注册 provider。
 * 参数 ctx: 宿主上下文（client/directory 等）；参数 _options: 包选项（未使用）；
 * 返回 hooks 对象（config / provider / auth）。
 */
// 只导出插件函数本身（default）与 _internal：magpie / A2P 宿主会把模块导出的每个函数都当作插件调用
const FreecodeAuthPlugin = async (ctx = {}, _options = {}) => {
  const refresher = createRefreshManager(ctx)

  return {
    /**
     * 向宿主配置注入 provider 基础信息与静态模型兜底表。
     * 参数 config: 宿主 configuration 对象（{ provider: {} }）。
     */
    async config(config) {
      config.provider ??= {}
      const entry = (config.provider[PROVIDER] ??= {})
      entry.name ??= PROVIDER_NAME
      entry.npm ??= SDK
      entry.api ??= API_BASE
      if (!entry.models || typeof entry.models !== "object" || !Object.keys(entry.models).length) {
        entry.models = staticModels()
      }
    },

    provider: {
      id: PROVIDER,
      npm: SDK,
      api: API_BASE,
      /**
       * 模型目录钩子：调用 workspace/funded-models，失败时回退宿主现有目录。
       * 参数 info: 宿主 providerInfo；参数 options: { auth, signal }；
       * 返回 id → 模型对象的 map。
       */
      async models(info, { auth, signal } = {}) {
        if (!auth?.access) return info.models
        try {
          const api = createApi(ctx, async () => auth, refresher)
          const data = await api.call("GET", "/funded-models", { query: { launches: "1" }, signal, auth })
          const list = Array.isArray(data?.models) ? data.models : []
          const out = {}
          for (const model of list) {
            if (typeof model?.id !== "string" || !model.id) continue
            out[model.id] = modelEntry(model.id, model.label)
          }
          if (Object.keys(out).length) console.log(`[freecode] 模型目录已更新：${Object.keys(out).join(",")}`)
          return Object.keys(out).length ? out : info.models
        } catch (error) {
          if (error?.signIn === "expired") throw error
          return info.models
        }
      },
    },

    auth: {
      provider: PROVIDER,
      icon: ICON,
      maxConcurrency: 4,
      refreshLead: 10 * 60_000,
      methods: [
        {
          type: "oauth",
          label: "浏览器登录 FreeCode（设备码）",
          instructions: "点击登录后会打开 freecode.sh 授权页，确认设备码并批准“Connect this computer?”即可。",
          /**
           * 发起设备码登录：请求设备码并打开授权页，回调里轮询令牌（带 DPoP）。
           * 参数 _inputs: 登录输入（无）；参数 context: { signal }；
           * 返回 { url, method:"auto", instructions, callback }。
           */
          async authorize(_inputs, { signal } = {}) {
            const code = await requestDeviceCode(signal)
            const dpopKey = await generateDpopKey()
            const url = code.verificationUriComplete || code.verificationUri
            const instructions = `请在浏览器打开 freecode 并使用 Google/GitHub 登录，批准设备码连接${
              code.userCode ? `（用户码：${code.userCode}）` : ""
            }`
            return {
              url,
              method: "auto",
              instructions,
              /**
               * 轮询设备令牌直到用户批准；成功后补充用户信息并返回凭据。
               * 参数 _code: 手动回调码（auto 模式不使用）；
               * 参数 context: { signal }；返回 { type:"success", ...凭据 } 或 { type:"failed", error }。
               */
              callback: async (_code, { signal: cbSignal } = {}) => {
                const useSignal = cbSignal || signal
                try {
                  const token = await pollDeviceToken({
                    deviceCode: code.deviceCode,
                    dpopKey,
                    interval: code.interval,
                    expiresIn: code.expiresIn,
                    signal: useSignal,
                  })
                  let result = completeAuth(token, dpopKey)
                  result = await enrichAuth(result, useSignal)
                  return { type: "success", ...result }
                } catch (error) {
                  return { type: "failed", error: String(error?.message || error) }
                }
              },
            }
          },
        },
      ],
      /**
       * 宿主 provider loader：返回访问 freecode 所需的选项与自定义 chat fetch。
       * 参数 getAuth: 宿主注入的凭据读取函数；参数 _info: providerInfo；
       * 返回 { baseURL, apiKey, fetch }。
       */
      loader(getAuth) {
        return {
          baseURL: API_BASE,
          apiKey: "freecode-dpop",
          fetch: createChatFetch(ctx, getAuth, refresher),
        }
      },
      /**
       * 宿主发起的令牌刷新钩子（经同一单飞锁，由宿主写回凭据）。
       * 参数 auth: 当前凭据；返回刷新后的凭据字段（access/refresh/expires/dpopKey...）。
       */
      async refresh(auth) {
        return refresher.refresh(auth, { writeBack: false })
      },
    },
  }
}

export default FreecodeAuthPlugin

/** 供单元测试使用的内部导出 */
export const _internal = { PROVIDER, modelEntry, staticModels, createApi }
