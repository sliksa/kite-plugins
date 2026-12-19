-- plugin-fast-dns：极速分流 DNS + 场景分流规则（on_config）
-- 用法：把整个目录复制到 <runtime_dir>/plugins/plugin-fast-dns/ 后，在 设置 → 插件 点「刷新」
--
-- 只碰三个地方：
--   config.dns.servers  两个解析器的上游主机名（dns_bootstrap / dns_direct 提速，只换主机名）
--   config.dns.rules    直连域名后缀规则（Steam / Apple 等补成 dns_direct，只加不删）
--   config.route.rules  场景分流规则（局域网 / 镜像直连、单线 AI·金融补漏，只加不改）
-- 两张 rules 表里的既有规则一条不改、一条不删；route.final / route.rule_set / inbounds /
-- experimental 一概不碰（宿主返回后还会用 rebuild_inbounds + restore_protected_fields
-- 再兜一层，这里也不去试探那条边界）。
--
-- 1) 引导 / 直连解析器提速
--    宿主固定产出两个解析器：dns_bootstrap（纯 IP 的明文 server，route.default_domain_resolver
--    指向它）与 dns_direct（国内 DoH，geosite-cn 与自定义直连域名走它）。它们的上游若是
--    「慢 / 被污染 / 绕远」的公共 DNS（114DNS、8.8.8.8、1.1.1.1 这类），换成国内极速的
--    223.5.5.5；明文解析器里填域名这种内核根本起不来的写法也一并修掉。
--    用户自建 / 局域网 / 私有 DoH（不在名单里的地址）一律不碰。
--
-- 2) 直连域名分流
--    把 Steam / Apple 这类「国内有 CDN、用国内解析拿到的 IP 就近接入」的域名，补成
--    dns.rules 里指向 dns_direct 的后缀规则，并插在 fakeip 兜底规则之前：这些域名因此
--    拿到真实国内 IP，不会被先丢进 fakeip 池再回查一次。
--
-- 3) 场景分流（route.rules）
--    Tailscale/CGNAT 网段（100.64.0.0/10）、局域网后缀、国内镜像站与国内大模型走直连；
--    单线模式（没有「AI 服务」/「金融交易」策略组）时，把 AI 与金融交易域名补到代理出站。
--
-- 兼容两种 server 写法（宿主 sing-box v1.14 出的是第一种）：
--   新式 { tag = "dns_direct", type = "https", server = "223.5.5.5", path = "/dns-query" }
--   旧式 { tag = "dns_direct", address = "https://223.5.5.5/dns-query" }
-- 只换主机名，scheme / 端口 / path / fragment 原样保留。
--
-- DNS 规则与 route 规则共用同一套注入器（下行「规则注入器」一节），三个不变量：
--   set-diff  按「条件字段 → 已覆盖值」整集合比对，只补缺的那几个值；不是只看某条规则的
--             第 1 个元素，也不会因为某个域名已被覆盖就漏掉整组里的其它域名
--   copy      写进配置的列表都是深拷贝，CFG 的模板表不会被宿主 / 内核反手改掉
--   anchor    统一算插入点：sniff / hijack-dns 之前绝不插（域名条件还没得出来），
--             fakeip / rule_set / quic / 无条件兜底规则之后也不插（塞在兜底后面等于死规则）
--
-- 兜底：dns 段不是 sing-box 形状（例如老宿主直接下发 mihomo 的 dns 段）、servers / rules /
-- route.rules 不是数组、任何一步抛错，都只记一条日志并原样返回配置——宁可插件不生效，
-- 也不能让内核拿着插件写坏的配置起不来。

local PREFIX = "plugin-fast-dns: "

local CFG = {
  -- 宿主 src/singbox/dns.rs 里的两个常量 tag
  bootstrap_tag = "dns_bootstrap", -- 引导解析器：明文 server，必须纯 IP
  direct_tag = "dns_direct",       -- 国内直连解析器：geosite-cn 与自定义直连域名走它
  -- 提速后的上游：阿里公共 DNS，明文 53 与 DoH 都在国内就近接入
  fast_ip = "223.5.5.5",
  -- 已经是极速上游的地址：命中就不再改写，重复执行完全幂等
  already_fast = {
    ["223.5.5.5"] = true,
    ["223.6.6.6"] = true,
    ["119.29.29.29"] = true,
  },
  -- 公认慢 / 被污染 / 绕远的公共解析器：出现在引导或直连解析器上就换成 fast_ip
  slow = {
    ["114.114.114.114"] = true, -- 114DNS：老牌，但劫持最严重
    ["180.76.76.76"] = true,    -- 百度 DNS：结果常指向自家 CDN
    ["8.8.8.8"] = true,         -- Google：国内明文查询必被污染
    ["8.8.4.4"] = true,
    ["1.1.1.1"] = true,         -- Cloudflare：国内明文绕远
    ["1.0.0.1"] = true,
  },
  -- fakeip 兜底解析器的 tag：注入的直连规则必须排在它前面
  fakeip_tags = { ["dns_fakeip"] = true },
  -- 直连域名（按后缀匹配）：国内 CDN 就近接入明显更快的一组
  direct_domains = {
    -- Steam：下载走国内加速节点，解析落境外反而多绕一圈
    "steamcontent.com",
    "steamstatic.com",
    "steampowered.com",
    "steamcommunity.com",
    "steamserver.net",
    -- Apple：App Store / iCloud / 系统更新都有国内节点
    "apple.com",
    "icloud.com",
    "icloud-content.com",
    "cdn-apple.com",
    "mzstatic.com",
    "apple-dns.net",
  },
  -- 场景分流：虚拟组网与局域网 CIDR（直连）
  route_direct_cidrs = {
    "100.64.0.0/10",
  },
  -- 场景分流：局域网、国内开发镜像与国内大模型后缀（直连）
  route_direct_suffixes = {
    "local",
    "lan",
    "home.arpa",
    "ts.net",
    "internal",
    "tuna.tsinghua.edu.cn",
    "mirrors.ustc.edu.cn",
    "mirrors.bfsu.edu.cn",
    "mirrors.nju.edu.cn",
    "mirrors.aliyun.com",
    "mirrors.cloud.tencent.com",
    "npmmirror.com",
    "rsproxy.cn",
    "deepseek.com",
    "moonshot.cn",
    "bigmodel.cn",
  },
  -- 单线模式（无并发策略组）下 AI 域名补漏到代理出站
  route_ai_suffixes = {
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "anthropic.com",
    "claude.ai",
    "gemini.google.com",
    "aistudio.google.com",
    "generativelanguage.googleapis.com",
    "cursor.sh",
    "cursor.com",
    "perplexity.ai",
  },
  -- 单线模式（无并发策略组）下金融交易域名补漏到代理出站
  route_finance_suffixes = {
    "tradovate.com",
    "ninjatrader.com",
    "tradingview.com",
    "tradingview-widget.com",
    "rithmic.com",
    "cqg.com",
    "interactivebrokers.com",
    "cmegroup.com",
  },
}

local function log(level, message)
  if kite ~= nil and kite.log ~= nil then
    kite.log(level, PREFIX .. message)
  end
end

-- 数组判定：只认 1..n 的连续整数键。JSON 对象（map）与混杂表一律当未知形状
local function is_array(value)
  if type(value) ~= "table" then return false end
  local count = 0
  for key in pairs(value) do
    if type(key) ~= "number" then return false end
    count = count + 1
  end
  return count == #value
end

-- 拆出「scheme://」前缀与 authority / 尾部（path、query、fragment）
local function split_upstream(raw)
  local text = tostring(raw)
  local prefix = ""
  local scheme, rest = text:match("^([%w+.-]+)://(.*)$")
  if scheme ~= nil then
    prefix = scheme .. "://"
    text = rest
  end
  local authority, tail = text:match("^([^/?#]*)(.*)$")
  return prefix, authority or "", tail or ""
end

-- authority → 主机 + 端口后缀：`[v6]:53` 与 `host:53` 都认，没有端口则后缀为 ""
local function split_authority(authority)
  local bracketed, suffix = authority:match("^%[(.-)%](.*)$")
  if bracketed ~= nil then return bracketed, suffix end
  local host, port = authority:match("^(.-)(:%d*)$")
  if host ~= nil then return host, port end
  return authority, ""
end

-- 归一成 CFG 表里用的小写主机名；空串返回 nil
local function upstream_host(raw)
  if type(raw) ~= "string" then return nil end
  local _, authority = split_upstream(raw)
  local host = split_authority(authority)
  host = string.lower(host)
  host = host:match("^%s*(.-)%s*$") or host
  if host == "" then return nil end
  return host
end

-- 只把主机名换成 address，端口 / path / fragment 原样跟着走
local function swap_host(raw, address)
  local prefix, authority, tail = split_upstream(raw)
  local _, suffix = split_authority(authority)
  return prefix .. address .. suffix .. tail
end

local function is_ipv4(host)
  local a, b, c, d = host:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  if a == nil then return false end
  for _, part in ipairs({ a, b, c, d }) do
    if tonumber(part) > 255 then return false end
  end
  return true
end

local function is_ip(host)
  return is_ipv4(host) or string.find(host, ":", 1, true) ~= nil
end

-- 明文解析器：没有 scheme 的裸地址，或者 udp / tcp —— 这类上游只认纯 IP
local function is_plaintext(server, raw)
  local scheme = tostring(raw):match("^([%w+.-]+)://")
  if scheme == nil then
    scheme = type(server["type"]) == "string" and server["type"] or ""
  end
  scheme = string.lower(scheme)
  return scheme == "" or scheme == "udp" or scheme == "tcp"
end

-- 新式用 server 字段（纯主机名），旧式用 address 字段（可能带 scheme / path）
local function upstream_field(server)
  if type(server["server"]) == "string" then return "server" end
  if type(server["address"]) == "string" then return "address" end
  return nil
end

-- 单条 server 提速：返回是否真的改过
local function upgrade(server)
  local field = upstream_field(server)
  if field == nil then return false end
  local raw = server[field]
  local host = upstream_host(raw)
  if host == nil or CFG.already_fast[host] then return false end
  -- 只有两种情况才动：公认慢 / 被污染的公共 DNS，或明文解析器里填了域名的坏配置
  local broken = is_plaintext(server, raw) and not is_ip(host)
  if not CFG.slow[host] and not broken then return false end
  local swapped = swap_host(raw, CFG.fast_ip)
  if swapped == raw then return false end
  server[field] = swapped
  log("info", "上游提速：" .. raw .. " → " .. swapped)
  return true
end

-- ── 规则注入器 ────────────────────────────────────────────────────────────────
-- dns.rules 与 route.rules 都是 sing-box 的「从上到下、首条命中即生效」数组，两侧的注入
-- 逻辑只差「哪个字段算范围、目标字段叫什么」，所以收成一套实现：
--   value_list / copy_values  归一与深拷贝（CFG 模板表只当只读源）
--   covered_values            整集合比对，算出已经覆盖了哪些值
--   anchor_slot               统一算插入点（floor 之后、ceiling 之前）
--   rule_injector             按插入点顺序补规则，插入点随每次插入后移

-- 插入点角色
--   HARD    必须排在新规则之前：sniff / hijack-dns 不先跑，域名条件根本取不到
--   SOFT    已存在的业务规则：新规则排在它们后面，不插队到用户自己的规则前面
--   CEILING 必须排在新规则之后：fakeip 兜底、rule_set / quic 锚点、无条件兜底规则
local HARD, SOFT, CEILING = "hard", "soft", "ceiling"

-- 单个字符串 / 字符串数组都认（sing-box 两种写法都合法），其他形状返回 nil
local function value_list(raw)
  if type(raw) == "string" then return { raw } end
  if type(raw) == "table" and is_array(raw) then return raw end
  return nil
end

-- 写进配置用的列表：深拷贝且只留字符串
-- 直接把 CFG 里的模板表挂到 config 上是隐性 bug：宿主 / 内核后续改配置会顺着引用改回
-- 模板，重复执行时集合比对跟着失真
local function copy_values(raw)
  local out = {}
  for _, value in ipairs(value_list(raw) or {}) do
    if type(value) == "string" then out[#out + 1] = value end
  end
  return out
end

-- 纯规则：规则对象只带 [field] 与 [target_key] 两个键
--
-- sing-box 里同一规则内不同条件字段是 AND：`domain` + `domain_suffix`、`rule_set` +
-- `domain_suffix` 这类组合只能命中两边同时成立的流量，不能保证 field 里的值真的走这个
-- 目标，因此不算「已覆盖」。本插件注入的正是纯规则，所以重复执行天然幂等
local function pure_rule(rule, field, target_key, target_value)
  if rule[target_key] ~= target_value then return false end
  if rule[field] == nil then return false end
  for key in pairs(rule) do
    if key ~= field and key ~= target_key then return false end
  end
  return true
end

-- 已覆盖值集合（统一小写）：同一字段的值可能分散在多条纯规则里，全部合并
local function covered_values(rules, field, target_key, target_value)
  local covered = {}
  for _, rule in ipairs(rules) do
    if type(rule) == "table" and pure_rule(rule, field, target_key, target_value) then
      for _, value in ipairs(value_list(rule[field]) or {}) do
        if type(value) == "string" then covered[string.lower(value)] = true end
      end
    end
  end
  return covered
end

-- 统一算插入点
--   1) 尽量落在最后一条 SOFT 规则之后（HARD 规则同样要越过）
--   2) 不越过第一条 CEILING 规则：落在兜底规则后面等于这条规则永远不生效
--   3) 绝不落在 HARD 规则之前或之上：宿主的 quic reject 偶尔会被更早的插件挤到
--      sniff 前面，这种情况以 sniff 为准（协议类规则不会遮住域名规则）
local function anchor_slot(rules, classify)
  local hard, soft, ceiling = nil, nil, nil
  for index, rule in ipairs(rules) do
    local role = nil
    if type(rule) == "table" then role = classify(rule) end
    if role == HARD then
      hard = index
    elseif role == SOFT then
      soft = index
    elseif role == CEILING and ceiling == nil then
      ceiling = index
    end
  end

  local last = hard
  if soft ~= nil and (last == nil or soft > last) then last = soft end
  local slot = (last ~= nil) and (last + 1) or (#rules + 1)
  if ceiling ~= nil and slot > ceiling then slot = ceiling end
  if hard ~= nil and slot <= hard then slot = hard + 1 end
  return slot
end

-- 注入器：同一张 rules 表上按优先级依次补规则
--   add(field, target_key, target_value, wanted) → 这次补了几个值
-- 每一项都是「集合差分 + 一条新规则」：不再用「某条规则的第 1 个元素在不在」代表整组
local function rule_injector(rules, slot)
  local injector = {
    rules = rules,
    slot = slot,
    groups = 0, -- 新增的规则条数
    values = 0, -- 新增的取值个数
  }

  function injector.add(field, target_key, target_value, wanted)
    local covered = covered_values(injector.rules, field, target_key, target_value)
    local missing, seen = {}, {}
    for _, value in ipairs(copy_values(wanted)) do
      local key = string.lower(value)
      if not covered[key] and not seen[key] then
        seen[key] = true
        missing[#missing + 1] = key
      end
    end
    if #missing == 0 then return 0 end
    local rule = { [field] = missing }
    rule[target_key] = target_value
    table.insert(injector.rules, injector.slot, rule)
    injector.slot = injector.slot + 1
    injector.groups = injector.groups + 1
    injector.values = injector.values + #missing
    return #missing
  end

  return injector
end

-- fakeip 兜底 tag 集合：常量名 + 任何 type = "fakeip" 的 server 的 tag
local function fakeip_tags(servers)
  local tags = {}
  for tag in pairs(CFG.fakeip_tags) do tags[tag] = true end
  for _, server in ipairs(servers) do
    if type(server) == "table" and server["type"] == "fakeip" then
      local tag = server["tag"]
      if type(tag) == "string" then tags[tag] = true end
    end
  end
  return tags
end

-- dns.rules 的角色：最后一条 dns_direct 规则之后，但绝不越过 fakeip 兜底规则
local function classify_dns_rule(fakeip)
  return function(rule)
    local server = rule["server"]
    if server == CFG.direct_tag then return SOFT end
    if type(server) == "string" and fakeip[server] then return CEILING end
    return nil
  end
end

-- 注入直连域名规则，返回新增的域名条数
local function inject_direct_domains(dns, servers)
  local existing = dns["rules"]
  if existing ~= nil and not is_array(existing) then
    log("warn", "dns.rules 不是数组，跳过直连域名注入")
    return 0
  end
  local rules = existing or {}
  local injector = rule_injector(rules, anchor_slot(rules, classify_dns_rule(fakeip_tags(servers))))
  local added = injector.add("domain_suffix", "server", CFG.direct_tag, CFG.direct_domains)
  if added == 0 then return 0 end
  -- dns.rules 原本不存在时才需要回填（存在时 insert 已经就地改好）
  if existing == nil then dns["rules"] = rules end
  log("info", "注入 " .. added .. " 个直连域名 → " .. CFG.direct_tag)
  return added
end

-- ── 场景分流 ──────────────────────────────────────────────────────────────────

local function find_outbound_tags(outbounds)
  local direct_tag = nil
  local has_proxy = false
  local has_ai_group = false
  local has_finance_group = false

  for _, ob in ipairs(outbounds) do
    if type(ob) == "table" and type(ob.tag) == "string" then
      if ob.type == "direct" and direct_tag == nil then
        direct_tag = ob.tag
      elseif ob.tag == "PROXY" then
        has_proxy = true
      elseif ob.tag == "AI 服务" then
        has_ai_group = true
      elseif ob.tag == "金融交易" then
        has_finance_group = true
      end
    end
  end

  return direct_tag, has_proxy, has_ai_group, has_finance_group
end

local function is_direct_only(route, direct_tag)
  if route.final ~= direct_tag then
    return false
  end
  for _, rule in ipairs(route.rules) do
    if type(rule) == "table" and type(rule.outbound) == "string" and rule.outbound ~= direct_tag then
      return false
    end
  end
  return true
end

-- 命中一切的写法：整段 v4/v6 网段，或空后缀（`DOMAIN-SUFFIX,.` 这类）
local MATCH_ALL_CIDR = { ["0.0.0.0/0"] = true, ["::/0"] = true }
local MATCH_ALL_SUFFIX = { [""] = true, ["."] = true }
-- 分流动作里「命中即结束」的两种；sniff 与 resolve 不是分流动作，不算兜底
local ROUTING_ACTION = { ["route"] = true, ["reject"] = true }

-- 无条件兜底规则：命中一切流量，排在它后面的规则永远轮不到
--   宿主 MATCH,REJECT 会追加一条无条件的 `{ "action": "reject" }`；
--   用户自定义规则里也可能出现 `0.0.0.0/0` / `domain_suffix: "."` 这种等价写法。
-- 只认这种「真的无条件」的规则：network / protocol 这类窄条件不遮住其它流量
local function catch_all_rule(rule)
  local cidrs = value_list(rule["ip_cidr"])
  if cidrs ~= nil then
    local all = #cidrs > 0
    for _, cidr in ipairs(cidrs) do
      if type(cidr) ~= "string" or not MATCH_ALL_CIDR[string.lower(cidr)] then
        all = false
        break
      end
    end
    if all then return true end
  end

  local suffixes = value_list(rule["domain_suffix"])
  if suffixes ~= nil then
    local all = #suffixes > 0
    for _, suffix in ipairs(suffixes) do
      if type(suffix) ~= "string" or not MATCH_ALL_SUFFIX[suffix] then
        all = false
        break
      end
    end
    if all then return true end
  end

  -- 只剩 action / outbound 这类非匹配键：条件全空 = 命中一切
  for key in pairs(rule) do
    if key ~= "action" and key ~= "outbound" then return false end
  end
  local action = rule["action"]
  if action == nil then return true end
  return type(action) == "string" and ROUTING_ACTION[string.lower(action)] == true
end

-- route.rules 的角色
--   sniff / hijack-dns        必须先跑，注入点只能在它们后面
--   rule_set / quic / 兜底    分流锚点，注入点必须在它们前面
--   其它（用户自定义规则）    排在它们后面，不覆盖用户的 custom-rules.txt
local function classify_route_rule(rule)
  local action = rule["action"]
  if action == "sniff" or action == "hijack-dns" then return HARD end
  if rule["rule_set"] ~= nil or rule["protocol"] == "quic" then return CEILING end
  if catch_all_rule(rule) then return CEILING end
  return SOFT
end

local function apply_scene_routes(config)
  if not is_array(config.outbounds) then return end
  local route = config.route
  if type(route) ~= "table" or not is_array(route.rules) then
    return
  end

  local direct_tag, has_proxy, has_ai_group, has_finance_group = find_outbound_tags(config.outbounds)
  if direct_tag == nil then return end
  -- 全局直连（无代理出站）时没有任何分流要做，原样返回
  if is_direct_only(route, direct_tag) then return end

  local proxy_tag = nil
  if has_proxy then
    proxy_tag = "PROXY"
  elseif type(route.final) == "string" and route.final ~= "" and route.final ~= direct_tag then
    proxy_tag = route.final
  end

  local rules = route.rules
  local injector = rule_injector(rules, anchor_slot(rules, classify_route_rule))

  injector.add("ip_cidr", "outbound", direct_tag, CFG.route_direct_cidrs)
  injector.add("domain_suffix", "outbound", direct_tag, CFG.route_direct_suffixes)
  -- 多节点并发模式（存在「AI 服务」/「金融交易」策略组）时让给策略组，不截胡
  if proxy_tag ~= nil then
    if not has_ai_group then
      injector.add("domain_suffix", "outbound", proxy_tag, CFG.route_ai_suffixes)
    end
    if not has_finance_group then
      injector.add("domain_suffix", "outbound", proxy_tag, CFG.route_finance_suffixes)
    end
  end

  if injector.groups > 0 then
    log("info", "注入 " .. injector.groups .. " 组场景分流规则（" .. injector.values .. " 项）")
  end
end

-- ── 入口 ──────────────────────────────────────────────────────────────────────

local function apply_dns(config)
  local dns = config["dns"]
  if type(dns) ~= "table" then
    log("info", "配置里没有 dns 段，跳过")
    return
  end
  -- mihomo 口径的 dns 段才有 enable；sing-box 段落里没有这个键，nil 不会命中
  if dns["enable"] == false then
    log("info", "dns 段被关闭（enable = false），跳过")
    return
  end
  local servers = dns["servers"]
  if not is_array(servers) then
    log("warn", "dns.servers 不是数组（不是 sing-box 1.12+ 形状），跳过")
    return
  end

  local upgraded, direct_ready = 0, false
  for _, server in ipairs(servers) do
    if type(server) == "table" and type(server["tag"]) == "string" then
      local tag = server["tag"]
      if tag == CFG.bootstrap_tag or tag == CFG.direct_tag then
        if upgrade(server) then upgraded = upgraded + 1 end
        -- 只要 servers 里真有这个 tag，规则引用就不会悬空（local / hosts 类型的 server 同样算）
        if tag == CFG.direct_tag then direct_ready = true end
      end
    end
  end

  -- 没有 dns_direct 解析器（宿主没产出 geosite-cn / 自定义直连域名）时，注入规则会变成
  -- 指向不存在 server 的悬空引用，内核直接起不来 —— 这种情况只做上游提速
  if not direct_ready then
    log("info", "配置里没有 " .. CFG.direct_tag .. " 解析器，跳过直连域名注入")
    return
  end
  inject_direct_domains(dns, servers)
  log("info", "dns 处理完成：提速 " .. upgraded .. " 个解析器")
end

local function apply(config)
  apply_dns(config)
  apply_scene_routes(config)
end

local function on_config(config, ctx)
  if type(config) ~= "table" then
    log("warn", "on_config 收到非 table 配置，原样返回")
    return config
  end
  -- 任何意外形状都在这里收口：宿主拿到的是原配置，最坏情况只是本插件不生效
  local ok, err = pcall(apply, config)
  if not ok then
    log("warn", "on_config 跳过：" .. tostring(err))
  end
  return config
end

return { on_config = on_config }
