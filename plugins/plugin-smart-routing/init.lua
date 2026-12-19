-- plugin-smart-routing：晚高峰智能路由（外置版）
-- 规则来源：Kite 内置 src/routing/smart.rs + src/egui_ui/smart_daemon.rs
-- 用法：复制整个目录到 <runtime_dir>/plugins/ 后在 设置 → 插件 点「刷新」
-- 依赖 Host API v1.2.1：plugin.json 必须显式声明 permissions.proxy_control = true
--
-- 设计纪律（与内置实现一致）：
--   - 场景隔离：只调度「流媒体」与「静态资源」，绝不自动切「AI 服务」「Telegram」「PROXY」
--   - 尊重用户：出现在 ctx.manual_overrides 里的目标组一律跳过，绝不覆盖手动选择
--   - 实测门禁：晚高峰整组测「高速协议 (QUIC)」，最低延迟 <= 600ms 才切过去，
--     否则（含非高峰）回退「稳定线路」（Kite 里的组名是「稳定协议 (TCP)」）
--   - 零冗余：目标组已经处在目标项时不做 select，省下每 tick 仅 4 次的切组预算
--
-- 宿主没有 os / io；时间来自 on_tick 的 ctx.local_hour / ctx.local_minute（v1.2.1），
-- 旧宿主只给 ctx.now_unix 时回退 UTC+8 推算；
-- 因此「上次测速时间」「上次调度结果」全部先写 kite.kv，再由 overview_cards 读

local PREFIX = "plugin-smart-routing: "

local CFG = {
  -- 高速协议组：调度目标，也是唯一被实测的对象
  quic_group = "高速协议 (QUIC)",
  -- 稳定线路：任务书里的「稳定线路」，Kite 实际组名是「稳定协议 (TCP)」
  stable_group = "稳定协议 (TCP)",
  -- 时区回退：仅当宿主未下发 ctx.local_hour / ctx.local_minute 时使用，默认东八区
  utc_offset_hours = 8,
  -- 晚高峰内两次 QUIC 实测的最小间隔（秒），与内置 600s 一致
  probe_every_secs = 600,
  -- 实测超时：宿主钳位 500..=5000
  probe_timeout_ms = 3000,
  -- QUIC 健康门禁（毫秒）：超过即视为被 UDP QoS 限速，不切过去
  quic_max_ms = 600,
  -- 非高峰回退偏好：按顺序取第一个存在于组内的候选
  -- 「流媒体」优先地区自动组，「静态资源」优先低倍率，最后兜底稳定协议
  targets = {
    {
      name = "流媒体",
      off_peak = { "自动香港", "自动台湾", "自动日本", "自动新加坡", "稳定协议 (TCP)" },
    },
    {
      name = "静态资源",
      off_peak = { "低倍率节点", "自动香港", "自动日本", "自动新加坡", "稳定协议 (TCP)" },
    },
  },
}

local DAY_SECS = 86400
local TRIGGER_TEXT = { timer = "定时", connected = "连接建立", network_change = "网络变动" }

local function log(level, message)
  if kite ~= nil and kite.log ~= nil then
    kite.log(level, PREFIX .. message)
  end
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

-- 只有一个持久键：state 同时承担「上次测速缓存」与「概览页数据源」
local function load_state()
  local raw = kv_get("state")
  if type(raw) ~= "table" then return {} end
  return raw
end

-- UTC 秒 + 时区偏移 → 本地当日分钟数（0..1439）
local function local_minutes(now_unix, offset_hours)
  local shifted = now_unix + offset_hours * 3600
  local secs = shifted % DAY_SECS
  if secs < 0 then secs = secs + DAY_SECS end
  return math.floor(secs / 60)
end

-- 当日分钟数 → "23:41"，供概览卡展示
local function format_minutes(minutes)
  return string.format("%02d:%02d", math.floor(minutes / 60) % 24, minutes % 60)
end

-- 本地当日分钟数：优先宿主下发的本机时区字段（v1.2.1），旧宿主回退 UTC 偏移推算
-- 返回 nil 表示两侧都拿不到时钟
local function local_clock(ctx, now_unix)
  local hour = tonumber(ctx.local_hour)
  local minute = tonumber(ctx.local_minute)
  if hour ~= nil and minute ~= nil and hour >= 0 and hour < 24 and minute >= 0 and minute < 60 then
    return math.floor(hour) * 60 + math.floor(minute)
  end
  if now_unix > 0 then return local_minutes(now_unix, CFG.utc_offset_hours) end
  return nil
end

-- 晚高峰 19:30-00:30：跨零点，用「或」判断
local function is_peak_clock(hour, minute)
  return hour > 19 or (hour == 19 and minute >= 30) or (hour == 0 and minute < 30)
end

local function is_peak(minutes)
  return is_peak_clock(math.floor(minutes / 60) % 24, minutes % 60)
end

-- 组快照按名字索引；all 只保留非空字符串
local function snapshot()
  local ok, groups = pcall(kite.proxy.groups)
  if not ok then return nil, tostring(groups) end
  if type(groups) ~= "table" then return nil, "宿主返回的策略组不是数组" end

  local by_name = {}
  for _, group in ipairs(groups) do
    if type(group) == "table" and type(group.name) == "string" and group.name ~= "" then
      local all = {}
      if type(group.all) == "table" then
        for _, item in ipairs(group.all) do
          if type(item) == "string" and item ~= "" then all[#all + 1] = item end
        end
      end
      by_name[group.name] = {
        name = group.name,
        now = type(group.now) == "string" and group.now or "",
        all = all,
      }
    end
  end
  return by_name
end

local function contains(list, value)
  for _, item in ipairs(list) do
    if item == value then return true end
  end
  return false
end

local function pick_first(all, prefs)
  for _, pref in ipairs(prefs) do
    if contains(all, pref) then return pref end
  end
  return nil
end

-- 组测速回包的最小可用延迟：优先宿主聚合的 best_ms，兼容只给 delays 的宿主
-- delays 可能是「节点名 → 毫秒」，也可能是「节点名 → { ok, delay_ms }」
local function best_delay(result)
  local best = tonumber(result.best_ms)
  if best ~= nil and best > 0 then return math.floor(best) end
  local delays = result.delays
  if type(delays) ~= "table" then return nil end
  for _, value in pairs(delays) do
    local ms = tonumber(value)
    if type(value) == "table" then
      ms = value.ok == true and tonumber(value.delay_ms) or nil
    end
    if ms ~= nil and ms > 0 and (best == nil or ms < best) then best = ms end
  end
  if best == nil or best <= 0 then return nil end
  return math.floor(best)
end

-- QUIC 健康实测：成功返回最低毫秒数，失败返回 nil 与原因
-- v1.2.1 优先 delay_group：一次调用并发测完整组，只占 1 次测速配额
-- 旧宿主没有 delay_group 时退回 delay，由宿主按组名取该组回包的单值
local function probe_quic()
  if type(kite.proxy.delay_group) == "function" then
    local ok, result = pcall(kite.proxy.delay_group, CFG.quic_group, CFG.probe_timeout_ms)
    if not ok then return nil, "组测速调用失败：" .. tostring(result) end
    if type(result) ~= "table" or result.ok ~= true then
      local reason = type(result) == "table" and result.reason or result
      return nil, tostring(reason or "组测速失败")
    end
    local best = best_delay(result)
    if best == nil then return nil, "组内无节点上报有效延迟" end
    return best, nil
  end

  local ok, result = pcall(kite.proxy.delay, CFG.quic_group, CFG.probe_timeout_ms)
  if not ok then
    return nil, "调用失败：" .. tostring(result)
  end
  if type(result) ~= "table" or result.ok ~= true then
    local reason = type(result) == "table" and result.reason or result
    return nil, tostring(reason or "测速失败")
  end
  local delay = tonumber(result.delay_ms)
  if delay == nil or delay <= 0 then
    return nil, "延迟数据无效"
  end
  return math.floor(delay), nil
end

-- 上一次实测的结论是否还能复用：同一时间窗口内、未过期、且当时确实跑过实测
-- 返回 true / false 表示复用到的健康判定；nil 表示必须重新实测
-- 窗口隔离靠 state.slot：它记录了产出结论时的窗口，切回晚高峰时旧结论自然失效
-- 强制触发（连接建立）一律重测：链路刚变，旧结论不可信
local function cached_verdict(state, now_ts, slot, forced)
  if forced then return nil end
  if state.slot ~= slot then return nil end
  local at = tonumber(state.probe_at) or 0
  if at <= 0 or now_ts < at then return nil end
  if now_ts - at >= CFG.probe_every_secs then return nil end
  local ms = tonumber(state.probe_ms)
  -- 有延迟值就以当前阈值重新判定（改 CFG 立刻生效）；ms 为 nil 说明上次实测失败
  return ms ~= nil and ms <= CFG.quic_max_ms
end

-- 用户手动覆盖集合：组名 → true（宿主只下发组名数组）
local function override_set(ctx)
  local set = {}
  if type(ctx.manual_overrides) ~= "table" then return set end
  for _, name in ipairs(ctx.manual_overrides) do
    if type(name) == "string" and name ~= "" then set[name] = true end
  end
  return set
end

-- 按「手动覆盖 + 时段 + QUIC 门禁」算每个目标组该切到哪；返回动作、跳过原因、切换失败
local function plan(groups, peak, quic_ok, overrides)
  local actions, skipped, failed = {}, {}, {}
  for _, target in ipairs(CFG.targets) do
    local group = groups[target.name]
    if overrides[target.name] then
      -- 用户手动切过这个组：本轮不碰，也不记为失败
      skipped[#skipped + 1] = target.name .. " 已尊重手动覆盖"
    elseif group == nil then
      skipped[#skipped + 1] = target.name .. " 不存在"
    elseif not contains(group.all, CFG.quic_group) then
      -- 单协议订阅不会出现 QUIC 候选，与内置 is_smart_group 同口径直接跳过
      skipped[#skipped + 1] = target.name .. " 无 QUIC 候选"
    else
      local desired = nil
      if peak and quic_ok then
        desired = CFG.quic_group
      else
        desired = pick_first(group.all, target.off_peak) or
          (contains(group.all, CFG.stable_group) and CFG.stable_group or nil)
      end
      if desired == nil then
        skipped[#skipped + 1] = target.name .. " 无可回退线路"
      elseif group.now == desired then
        -- 已在目标上：零动作，避免冗余 select 触发内核重连
      else
        local ok, selected, err = pcall(kite.proxy.select, group.name, desired)
        if ok and selected == true then
          actions[#actions + 1] = group.name .. "→" .. desired
        else
          failed[#failed + 1] = group.name .. "→" .. desired .. "(" .. tostring(err or selected) .. ")"
          log("warn", "切换 " .. group.name .. " → " .. desired .. " 失败：" .. tostring(err or selected))
        end
      end
    end
  end
  return actions, skipped, failed
end

-- 本轮 tick 的 QUIC 门禁结论
-- probed 为 true 表示本轮真的跑了实测，只有这种转移才允许改写测速缓存；
-- 非高峰与「目标组全部手动覆盖」只是不做判定，历史 probe_at / probe_ms 原样留给概览卡
local function assess_quic(state, ctx, slot, now_ts, all_overridden)
  if slot ~= "peak" then
    return { ok = false, probed = false, note = "非高峰，保持稳定线路" }
  end
  if all_overridden then
    -- 目标组全被手动覆盖，本轮没有任何切换动作，实测纯属浪费预算
    return { ok = false, probed = false, note = "目标组均已手动覆盖，跳过实测" }
  end

  local cached = cached_verdict(state, now_ts, slot, ctx.reason == "connected")
  if cached ~= nil then return { ok = cached, probed = false } end

  local ms, reason = probe_quic()
  if ms == nil then
    return { ok = false, probed = true, note = "QUIC 实测失败：" .. tostring(reason) }
  end
  local ok = ms <= CFG.quic_max_ms
  return {
    ok = ok,
    probed = true,
    ms = ms,
    note = ok and ("QUIC 健康 " .. ms .. "ms") or ("QUIC 偏慢 " .. ms .. "ms，保持稳定线路"),
  }
end

-- 统一的收尾：公共字段落盘，四条退出路径共用，避免漏写或重复写
local function settle(state, now_ts, slot, note)
  state.at, state.slot = now_ts, slot
  if note ~= nil then state.note = note end
  kv_set("state", state)
end

local function on_tick(ctx)
  if type(kite.proxy) ~= "table" then
    if kv_get("warned") == nil then
      kv_set("warned", 1)
      log("error", "宿主未提供 kite.proxy（需要 Host API v1.2+）")
    end
    return
  end

  ctx = type(ctx) == "table" and ctx or {}
  local now_ts = math.floor(tonumber(ctx.now_unix) or 0)
  local trigger = TRIGGER_TEXT[ctx.reason] or tostring(ctx.reason or "timer")
  local state = load_state()

  -- 时段判定：v1.2.1 用宿主本机时区的 hour / minute，旧宿主回退 now_unix + UTC+8
  local minutes = local_clock(ctx, now_ts)
  local slot, note = "offpeak", nil
  if minutes ~= nil then
    if is_peak(minutes) then slot = "peak" end
    state.clock = format_minutes(minutes)
  else
    note = "时钟不可用，按非高峰处理"
  end

  -- 0) 手动覆盖：命中的组本轮直接跳过，绝不把用户的选择纠正回去
  local overrides = override_set(ctx)
  local overridden = {}
  for _, target in ipairs(CFG.targets) do
    if overrides[target.name] then overridden[#overridden + 1] = target.name end
  end
  state.overrides = table.concat(overridden, "、")

  if ctx.mode == "direct" then
    return settle(state, now_ts, slot, "直连模式，跳过代理调度")
  end

  local groups, snapshot_error = snapshot()
  if groups == nil then
    settle(state, now_ts, slot, "读取策略组失败：" .. tostring(snapshot_error))
    log("warn", state.note)
    return
  end

  -- 1) QUIC 门禁：只在晚高峰实测
  local verdict = assess_quic(state, ctx, slot, now_ts, #overridden == #CFG.targets)
  note = note or verdict.note
  if verdict.probed then
    -- 只有真跑过实测才改写测速缓存：失败时 ms 为 nil，属于有效结论，显式清掉过期历史值；
    -- 其余分支（非高峰 / 跳过实测）不碰这几个字段，probe_ms 保留下来供概览卡展示
    -- quic_ok 与 probe_* 同属一次实测的结论，仍按旧 KV 形状随实测一起落盘
    state.probe_at, state.probe_ms = now_ts, verdict.ms
    state.probe_clock, state.quic_ok = state.clock, verdict.ok
    log("info", "QUIC 门禁：" .. tostring(verdict.note))
  end

  -- 2) 规划并执行切换；actions 为空说明全部已在目标位或已被手动覆盖
  local actions, skipped, failed = plan(groups, slot == "peak", verdict.ok, overrides)
  local summary = "无需切换"
  if #failed > 0 then
    summary = "切换失败：" .. table.concat(failed, "、")
  elseif #actions > 0 then
    summary = "已切换：" .. table.concat(actions, "、")
  elseif #skipped > 0 then
    summary = "跳过：" .. table.concat(skipped, "、")
  end

  state.switched = #actions
  state.actions, state.note = table.concat(actions, "、"), note or ""
  settle(state, now_ts, slot)

  local note_text = note or ""
  local override_note = state.overrides ~= "" and ("，已尊重手动覆盖：" .. state.overrides) or ""
  log("info", "[" .. trigger .. "] " .. (slot == "peak" and "晚高峰" or "非高峰") ..
    (verdict.probed and "（本轮实测）" or "") .. "，" .. summary .. override_note ..
    (note_text ~= "" and ("（" .. note_text .. "）") or ""))
end

-- 概览卡：当前时段 / QUIC 实测 / 上次调度结果，最多 6 行
local function overview_cards(ctx)
  local state = load_state()
  local rows = {}

  if state.at == nil then
    return {
      title = "晚高峰智能路由",
      rows = {
        { label = "状态", value = "尚未评估", tone = "normal" },
        { label = "窗口", value = "19:30-00:30", tone = "normal" },
      },
    }
  end

  local at = tonumber(state.at) or 0
  local peak = state.slot == "peak"
  local clock = type(state.clock) == "string" and state.clock
    or (at > 0 and format_minutes(local_minutes(at, CFG.utc_offset_hours)) or "—")
  rows[#rows + 1] = {
    label = "当前时段",
    value = (peak and "晚高峰 " or "非高峰 ") .. clock,
    tone = peak and "accent" or "normal",
  }

  local overridden = type(state.overrides) == "string" and state.overrides or ""
  if overridden ~= "" then
    rows[#rows + 1] = { label = "手动覆盖", value = overridden .. "（不接管）", tone = "warn" }
  end

  local ms = tonumber(state.probe_ms)
  local tone, text
  if not peak then
    tone, text = "normal", "非高峰不测速"
  elseif ms == nil then
    tone, text = "error", "不可达"
  else
    tone = ms <= CFG.quic_max_ms and "ok" or "warn"
    text = ms .. " ms"
  end
  rows[#rows + 1] = { label = "QUIC 实测", value = text, tone = tone }

  local probe_at = tonumber(state.probe_at) or 0
  local probe_clock = type(state.probe_clock) == "string" and state.probe_clock
    or (probe_at > 0 and format_minutes(local_minutes(probe_at, CFG.utc_offset_hours)) or nil)
  rows[#rows + 1] = {
    label = "上次测速",
    value = probe_clock or "—",
    tone = "normal",
  }

  local switched = math.floor(tonumber(state.switched) or 0)
  local actions = type(state.actions) == "string" and state.actions or ""
  local note = type(state.note) == "string" and state.note or ""
  rows[#rows + 1] = {
    label = "上次调度",
    value = actions ~= "" and actions or (note ~= "" and note or "无需切换"),
    tone = switched > 0 and "accent" or "normal",
  }

  rows[#rows + 1] = {
    label = "本次切换",
    value = switched .. " 组",
    tone = switched > 0 and "accent" or "ok",
  }

  while #rows > 6 do
    table.remove(rows)
  end
  return { title = "晚高峰智能路由", rows = rows }
end

return { on_tick = on_tick, overview_cards = overview_cards }
