-- plugin-ai-probes：AI 与流媒体解锁探测
--
-- 契约（与 prism 源码逐条核对过，见 docs/PLUGIN-ARCHITECTURE.md §4.4 / §4.5）：
--   probes          每插件最多 16 条（plugin/hooks.rs MAX_PROBES_PER_PLUGIN）· 全链 64 条；
--                   id 只允许 [a-z0-9_.-]、1..=64 字节；name 缺省取 id、截断到 64 字符；
--                   url 必须过 subscription::guard_download_url（只收 http(s)，拦回环与链路本地）；
--                   expect_status 可选整数 100..599，声明后按「精确相等」判定，未声明复用 2xx 口径；
--                   role 可选 "primary" / "auxiliary"（ADR-0019 / ADR-0020），老客户端会自动忽略
--   overview_cards  ctx 只有 { plugin_id }（没有时间源，也读不到探测结果）；单卡最多 6 行，
--                   title ≤ 48 / label ≤ 32 / value ≤ 64 字符，tone 只认
--                   normal / accent / ok / warn / error，其余回落 normal
--
-- 合并规则（service_probe/targets.rs：内置 13 条在前，插件探测源按声明顺序追加，
-- 去重键是 id 与 trim 后的 url，先到先得），所以本插件刻意做了两件事：
--   1. 所有 id 都带 ai_ / stream_ 前缀：内置已有 claude / chatgpt / gemini / netflix，
--      同名 id 会被静默丢弃；
--   2. 不复用内置那几条 robots.txt / cdn-cgi/trace 地址，只补内置没有的口径 ——
--      AI 服务的 API 区域门禁、Netflix 片库标题，以及内置完全没探的流媒体落地。
--
-- 沙箱内没有 os / io / debug，也没有网络与时间；本插件不读 kv、不发请求，
-- probes 与 overview_cards 共用下面同一张声明表，卡片不会和实际注入的条目走偏。

local PREFIX = "plugin-ai-probes: "

-- 宿主对单个插件的探测源上限：超出部分由宿主丢弃，这里提前裁掉并记日志
local MAX_PROBES = 16
-- 宿主对探测源 name 的截断口径
local MAX_NAME_CHARS = 64
-- 卡片 value 上限 64 字符：留 4 个字符给省略号，避免宿主再截一次
local MAX_VALUE_CHARS = 60
-- 宿主对单卡的最大行数
local MAX_ROWS = 6

local function log(level, message)
  if kite and kite.log then
    kite.log(level, PREFIX .. message)
  end
end

---------------------------------------------------------------------------
-- 探测源声明
--
-- `short` 只用于概览卡的行文本，选点理由写成注释，两者都不会下发给宿主：
-- 宿主认 id / name / url / expect_status / role 五个字段（老客户端忽略 role），
-- 这里只把这五个字段拼进 probes，导出的清单保持干净。
---------------------------------------------------------------------------

-- AI 区域门禁：三家都用「无凭据时它们的真实拒绝码」当可达证据。
-- 这些 API 域名在受支持地区一定给状态码，在受限地区则整域被阻断（连接失败、没有状态码），
-- 所以「401/403」这类精确断言比内置的 robots.txt / Cloudflare trace 更能反映区域问题。
-- 按 ADR-0019，AI 探测走辅助线（role = "auxiliary"），与内置 chatgpt / claude / gemini 同口径。
local AI_TARGETS = {
  {
    id = "ai_openai_api",
    name = "OpenAI API 区域",
    short = "OpenAI",
    -- 免鉴权 GET：受支持地区固定 401（缺 Bearer），OpenAI 对不支持地区直接 403
    url = "https://api.openai.com/v1/models",
    expect_status = 401,
    role = "auxiliary",
  },
  {
    id = "ai_claude_api",
    name = "Claude API 区域",
    short = "Claude",
    -- 同口径：无 key 时 401，Anthropic 对不支持地区同样是 403
    url = "https://api.anthropic.com/v1/models",
    expect_status = 401,
    role = "auxiliary",
  },
  {
    id = "ai_gemini_api",
    name = "Gemini API 区域",
    short = "Gemini",
    -- 不带 key 时 Google 侧返回 403 PERMISSION_DENIED，说明边缘可达；
    -- 该域名在受限地区是网络层阻断，拿不到任何状态码
    url = "https://generativelanguage.googleapis.com/v1beta/models",
    expect_status = 403,
    role = "auxiliary",
  },
}

-- 流媒体落地：内置只探了 netflix / spotify / youtube 的 robots.txt，
-- Disney+ / Prime Video / HBO Max / Apple TV+ 完全没覆盖；Netflix 则补一条片库口径。
-- 按 ADR-0019，流媒体属于通用代理目标，走主力线（role = "primary"），与内置 netflix 同口径。
local STREAM_TARGETS = {
  {
    id = "stream_netflix_catalog",
    name = "Netflix 片库",
    short = "Netflix",
    -- 第一方原创标题：全部片库都有，片库里没有的地区返回 404（探测不跟跳转），
    -- 这是内置 robots.txt 那条看区间限制看不出来的真·解锁信号
    url = "https://www.netflix.com/title/80057281",
    expect_status = 200,
    role = "primary",
  },
  {
    id = "stream_disney",
    name = "Disney+",
    short = "Disney+",
    -- robots.txt 是 CDN 静态小文件：不触发版权清单请求，也不会因为未登录跳转
    url = "https://www.disneyplus.com/robots.txt",
    role = "primary",
  },
  {
    id = "stream_prime_video",
    name = "Prime Video",
    short = "Prime Video",
    url = "https://www.primevideo.com/robots.txt",
    role = "primary",
  },
  {
    id = "stream_hbomax",
    name = "HBO Max",
    short = "HBO Max",
    -- max.com 会 301 到 hbomax.com，而探测不跟跳转（3xx 判失败），所以直接写终点域名
    url = "https://www.hbomax.com/robots.txt",
    role = "primary",
  },
  {
    id = "stream_apple_tv",
    name = "Apple TV+",
    short = "Apple TV+",
    url = "https://tv.apple.com/robots.txt",
    role = "primary",
  },
}

---------------------------------------------------------------------------
-- 归一：把上面带注释的声明压成宿主契约里的五个字段
---------------------------------------------------------------------------

-- 与 hooks.rs is_valid_probe_id 同一口径
local function is_valid_probe_id(id)
  if type(id) ~= "string" then
    return false
  end
  if #id < 1 or #id > 64 then
    return false
  end
  return id:match("^[a-z0-9_.%-]+$") ~= nil
end

local function trim(text)
  return (text:gsub("^%s+", ""):gsub("%s+$", ""))
end

-- 按字符截断（宿主也按字符算），不会把中文名截成半个字符
-- utf8.len 遇到非法字节会抛错，卡片不能因为一个名字整张消失，所以统一 pcall
local function char_count(text)
  local ok, length = pcall(utf8.len, text)
  if ok and length then
    return length
  end
  return #text
end

local function truncate_chars(text, cap)
  if char_count(text) <= cap then
    return text
  end
  local offset = utf8.offset(text, cap + 1)
  if not offset then
    return text
  end
  return text:sub(1, offset - 1)
end

-- 单条声明 → { id, name, url, expect_status, role? }；非法条目返回 nil 并记一条 warn，
-- 让改这张表的人立刻在日志里看到原因，而不是被宿主静默跳过
local function normalize(entry)
  if type(entry) ~= "table" then
    log("warn", "探测源条目必须是 table，已跳过")
    return nil
  end

  local id = type(entry.id) == "string" and trim(entry.id) or ""
  if not is_valid_probe_id(id) then
    log("warn", "探测源 id 非法（只允许 [a-z0-9_.-]，1..=64 字节）：" .. tostring(entry.id))
    return nil
  end

  local url = type(entry.url) == "string" and trim(entry.url) or ""
  if url:match("^https://[^%s/]+") == nil then
    log("warn", "探测源 " .. id .. " 的 url 必须是 https 地址：" .. url)
    return nil
  end

  local name = type(entry.name) == "string" and trim(entry.name) or ""
  if name == "" then
    name = id
  end

  local probe = { id = id, name = truncate_chars(name, MAX_NAME_CHARS), url = url }

  -- expect_status 缺省表示「2xx 即可」；给了就必须是 100..599 的整数
  local expected = entry.expect_status
  if expected ~= nil then
    if type(expected) == "number" and expected == math.floor(expected)
      and expected >= 100 and expected <= 599 then
      probe.expect_status = expected
    else
      log("warn", "探测源 " .. id .. " 的 expect_status 必须是 100..599 的整数，已忽略该断言")
    end
  end

  -- role（ADR-0019 / ADR-0020）：可选线路角色标签（"primary" / "auxiliary"）；
  -- 非法值只忽略标签并保留探测目标，与宿主 parse_probe_role 同口径；
  -- 老客户端未实现 role 解析时会自动忽略该键，不影响原有探测行为
  local role = entry.role
  if role ~= nil then
    if type(role) == "string" then
      local lowered = trim(role):lower()
      if lowered == "primary" or lowered == "auxiliary" then
        probe.role = lowered
      else
        log("warn", "探测源 " .. id .. " 的 role 非法（只允许 primary / auxiliary），已忽略该标签")
      end
    else
      log("warn", "探测源 " .. id .. " 的 role 必须是字符串，已忽略该标签")
    end
  end

  local short = type(entry.short) == "string" and trim(entry.short) or ""
  return probe, short ~= "" and short or probe.name
end

-- 依次压入 out，同时收集卡片要用的短名；返回真正注入的条数
local function append_probes(entries, out, shorts)
  local added = 0
  for _, entry in ipairs(entries) do
    if #out >= MAX_PROBES then
      log("warn", "探测源超过宿主上限 " .. MAX_PROBES .. " 条，后续条目已忽略")
      break
    end
    local probe, short = normalize(entry)
    if probe then
      out[#out + 1] = probe
      shorts[#shorts + 1] = short
      added = added + 1
    end
  end
  return added
end

local PROBES = {}
local AI_SHORTS = {}
local STREAM_SHORTS = {}
local AI_COUNT = append_probes(AI_TARGETS, PROBES, AI_SHORTS)
local STREAM_COUNT = append_probes(STREAM_TARGETS, PROBES, STREAM_SHORTS)

---------------------------------------------------------------------------
-- overview_cards：只汇总「本插件往探测面板注入了什么」
--
-- ctx 只有 plugin_id，宿主不把探测结果交给插件，所以这张卡不做结果播报 ——
-- 结果按目标 id 显示在内置的「服务解锁」区，插件卡只负责口径与覆盖面。
---------------------------------------------------------------------------

-- 用「 · 」拼接服务名，超长就收尾加省略号：value 上限 64 字符
local function join_limited(items, cap)
  local text = ""
  for _, item in ipairs(items) do
    local candidate = text == "" and item or (text .. " · " .. item)
    if char_count(candidate) <= cap then
      text = candidate
    else
      if text == "" then
        return item -- 单个名字就超长：交给宿主按 64 字符裁
      end
      return text .. " …"
    end
  end
  return text
end

local function overview_cards(ctx)
  -- ctx 现在只有 plugin_id，宿主不把探测结果交出来，这里用不到它；
  -- 形参保留是为了跟 §4.5 的签名一致，也方便日后宿主补字段
  local rows = {
    {
      label = "AI 区域门禁",
      value = join_limited(AI_SHORTS, MAX_VALUE_CHARS),
      tone = AI_COUNT > 0 and "accent" or "warn",
    },
    {
      label = "流媒体落地",
      value = join_limited(STREAM_SHORTS, MAX_VALUE_CHARS),
      tone = STREAM_COUNT > 0 and "accent" or "warn",
    },
    {
      label = "注入探测源",
      value = string.format("%d 条 · 宿主上限 %d 条", #PROBES, MAX_PROBES),
      tone = "normal",
    },
    {
      label = "判定口径",
      value = "AI 精确 401/403 · 流媒体 2xx",
      tone = "normal",
    },
    {
      label = "与内置查重",
      value = "id 与 URL 都不撞内置 13 条",
      tone = "ok",
    },
    {
      label = "局限",
      value = "只看状态码，不读正文",
      tone = "warn",
    },
  }

  -- 宿主也会裁到 6 行，这里先裁，保证「声明什么就显示什么」
  while #rows > MAX_ROWS do
    table.remove(rows)
  end

  -- title 上限 48 字符；这里固定短标题，仅作防御
  return { title = truncate_chars("AI 与流媒体探测", 48), rows = rows }
end

return {
  probes = PROBES,
  overview_cards = overview_cards,
}
