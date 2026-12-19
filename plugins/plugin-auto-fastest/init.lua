-- plugin-auto-fastest：运行期动态调优示例（on_tick + kite.proxy + overview_cards）
-- 复制整个目录到 <runtime_dir>/plugins/ 后在 设置 → 插件 点「刷新」
-- 需要 Host API v1.2：plugin.json 必须显式声明 permissions.proxy_control = true
-- 宿主 60s 定时触发 on_tick，连接建立 / 网络变动后（10s 防抖）再触发一次

local PREFIX = "plugin-auto-fastest: "

local CFG = {
  group = "PROXY",         -- 目标策略组，缺失时回落到第一个可用的 Selector 组
  slow_ms = 300,           -- 当前节点超过该延迟才换线
  min_gain_ms = 50,        -- 新节点至少快这么多才切，抑制抖动
  fail_limit = 2,          -- 连续失败几次判定熔断
  cooldown_secs = 300,     -- 熔断时长（秒）
  probe_timeout_ms = 1500, -- 单次测速超时，宿主钳位 500..=5000
  max_candidates = 6,      -- 单次最多测几个候选（宿主上限 16 次 delay / tick）
  max_tracked = 64,        -- kv 里最多保留多少个节点的健康记录
}

-- 内置 / 功能性策略组一律不操作
local RESERVED = { DIRECT = true, REJECT = true, ["REJECT-DROP"] = true, PASS = true,
                   AUTO = true, GLOBAL = true, COMPATIBLE = true }
local TRIGGER_TEXT = { timer = "定时", connected = "连接建立", network_change = "网络变动" }

local function log(level, message)
  if kite ~= nil and kite.log ~= nil then kite.log(level, PREFIX .. message) end
end

local function kv_get(key)
  local ok, value = pcall(kite.kv.get, key)
  return ok and value or nil
end

local function kv_set(key, value)
  local ok, err = pcall(kite.kv.set, key, value)
  if not ok then log("warn", "写入 " .. key .. " 失败：" .. tostring(err)) end
  return ok
end

-- 状态只有一个键：health[节点名] = { fails = 连续失败数, until_ts = 熔断截止时间 }
local function load_health()
  local raw, health = kv_get("health"), {}
  if type(raw) ~= "table" then return health end
  for name, entry in pairs(raw) do
    if type(name) == "string" and type(entry) == "table" then
      health[name] = { fails = math.floor(tonumber(entry.fails) or 0),
                       until_ts = math.floor(tonumber(entry.until_ts) or 0) }
    end
  end
  return health
end

local function is_cooling(health, node, now_ts)
  local entry = health[node]
  return entry ~= nil and entry.until_ts > now_ts
end

local function record(health, node, delay, now_ts)
  if node == nil or node == "" then return end
  local entry = health[node] or { fails = 0, until_ts = 0 }
  health[node] = entry
  entry.fails = delay ~= nil and 0 or entry.fails + 1
  entry.until_ts = 0
  if delay == nil and entry.fails >= CFG.fail_limit then
    entry.fails = 0
    entry.until_ts = now_ts + CFG.cooldown_secs
    log("warn", "节点 " .. node .. " 连续失败，熔断 " .. CFG.cooldown_secs .. " 秒")
  end
end

-- 丢弃已无意义的状态，顺带算出当前熔断节点数
local function prune(health, alive, now_ts, current)
  local kept, total, cooling = {}, 0, 0
  for name, entry in pairs(health) do
    if entry.until_ts > now_ts then cooling = cooling + 1 end
    local useful = entry.until_ts > now_ts or entry.fails > 0 or alive[name] or name == current
    if useful and total < CFG.max_tracked then
      kept[name] = entry
      total = total + 1
    end
  end
  return kept, cooling
end

-- 成功返回毫秒数；失败返回 nil 与原因
local function probe(node)
  local ok, result = pcall(kite.proxy.delay, node, CFG.probe_timeout_ms)
  if ok and type(result) == "table" and result.ok == true then
    local delay = tonumber(result.delay_ms)
    if delay ~= nil and delay > 0 then return math.floor(delay), nil end
    return nil, "延迟数据无效"
  end
  local reason = type(result) == "table" and result.reason or result
  return nil, tostring(reason or "测速失败")
end

local function pick_group(locked)
  local ok, groups = pcall(kite.proxy.groups)
  if not ok or type(groups) ~= "table" then
    log("warn", "读取策略组失败：" .. tostring(groups))
    return nil
  end
  local fallback = nil
  for _, group in ipairs(groups) do
    local usable = type(group) == "table" and group.type == "Selector"
      and type(group.name) == "string" and not RESERVED[group.name]
      and not locked[group.name]
      and type(group.all) == "table" and #group.all > 0
    if usable and group.name == CFG.group then return group end
    if usable and fallback == nil then fallback = group end
  end
  return fallback
end

-- 用户手动切过的组：本轮不做测速，也不做切换（宿主 select 还会再复核一次）
local function locked_set(ctx)
  local set = {}
  if type(ctx.manual_overrides) ~= "table" then return set end
  for _, name in ipairs(ctx.manual_overrides) do
    if type(name) == "string" and name ~= "" then set[name] = true end
  end
  return set
end

local function on_tick(ctx)
  if type(kite.proxy) ~= "table" then
    if kv_get("warned") == nil then
      kv_set("warned", 1)
      log("error", "宿主未提供 kite.proxy（需要 Host API v1.2）")
    end
    return
  end

  ctx = type(ctx) == "table" and ctx or {}
  local now_ts = math.floor(tonumber(ctx.now_unix) or 0)
  local trigger = TRIGGER_TEXT[ctx.reason] or tostring(ctx.reason or "timer")
  -- 手动锁定的组连测速都不做：pick_group 直接跳过，省下整组预算
  local locked = locked_set(ctx)
  local group = pick_group(locked)
  if group == nil then
    log("info", "没有未被手动锁定的 Selector 策略组，跳过本轮")
    return
  end
  if ctx.mode == "direct" then
    log("info", "直连模式没有代理链路，跳过本轮")
    return
  end

  local health = load_health()
  local current = type(group.now) == "string" and group.now or ""
  local alive, candidates = {}, {}
  for _, node in ipairs(group.all) do
    if type(node) == "string" and node ~= "" then
      alive[node] = true
      if node ~= current and not RESERVED[node] then candidates[#candidates + 1] = node end
    end
  end

  -- 1) 当前节点：熔断期内直接跳过，省下一次 delay 预算
  local current_ms, reason = nil, nil
  if current == "" then
    reason = "未选中节点"
  elseif is_cooling(health, current, now_ts) then
    reason = "当前节点熔断中"
  else
    current_ms = probe(current)
    record(health, current, current_ms, now_ts)
    if current_ms == nil then
      reason = is_cooling(health, current, now_ts) and "当前节点连续失败，已熔断"
        or "当前节点不可用"
    elseif current_ms > CFG.slow_ms then
      reason = "当前节点偏慢 " .. current_ms .. "ms"
    else
      reason = "当前节点正常"
    end
  end

  -- 2) 只在不健康或偏慢时测候选，单 tick 最多 6 次
  local unhealthy = current == "" or current_ms == nil
  local need_better = unhealthy or current_ms > CFG.slow_ms
  local best, best_ms, probed = nil, nil, 0
  if need_better then
    for _, node in ipairs(candidates) do
      if probed >= CFG.max_candidates then break end
      if not is_cooling(health, node, now_ts) then
        probed = probed + 1
        local delay = probe(node)
        record(health, node, delay, now_ts)
        if delay ~= nil and (best_ms == nil or delay < best_ms) then
          best, best_ms = node, delay
        end
      end
    end
  end

  -- 3) 不可达时任何可用候选都算收益；仅偏慢时必须快出 min_gain_ms
  local switched = false
  if best ~= nil and (unhealthy or best_ms + CFG.min_gain_ms <= current_ms) then
    local ok, selected, err = pcall(kite.proxy.select, group.name, best)
    if ok and selected == true then
      switched = true
      reason = reason .. " → 切到 " .. best .. " " .. best_ms .. "ms"
      current, current_ms = best, best_ms
    else
      log("warn", "切换 " .. group.name .. " → " .. best .. " 失败：" .. tostring(err or selected))
      reason = reason .. " → 切换失败"
    end
  elseif need_better then
    reason = reason .. (best == nil and "，无可用候选" or "，候选提速不足")
  end

  local cooling
  health, cooling = prune(health, alive, now_ts, current)
  kv_set("health", health)
  kv_set("summary", { at = now_ts, group = group.name, current = current, current_ms = current_ms,
                      switched = switched, cooling = cooling, probed = probed,
                      trigger = trigger, reason = reason })
  log("info", "[" .. trigger .. "] " .. group.name .. "：" .. reason)
end

local function overview_cards(ctx)
  local summary = kv_get("summary")
  if type(summary) ~= "table" then
    return { title = "智能优选", rows = { { label = "状态", value = "尚未评估", tone = "normal" } } }
  end

  local ms = tonumber(summary.current_ms)
  local cooling = math.floor(tonumber(summary.cooling) or 0)
  local rows = {
    { label = "当前节点", value = tostring(summary.current or "—"), tone = "accent" },
    { label = "当前延迟", value = ms ~= nil and (math.floor(ms) .. " ms") or "不可达",
      tone = ms == nil and "error" or (ms <= CFG.slow_ms and "ok" or "warn") },
    { label = "熔断中", value = cooling .. " 个", tone = cooling > 0 and "warn" or "ok" },
    { label = "上次评估", value = tostring(summary.reason or "—"), tone = "normal" },
    { label = "触发来源", value = tostring(summary.trigger or "定时") .. " · 候选 " ..
        tostring(summary.probed or 0) .. " 个",
      tone = summary.switched == true and "accent" or "normal" },
  }
  return { title = "智能优选", rows = rows }
end

return { on_tick = on_tick, overview_cards = overview_cards }
