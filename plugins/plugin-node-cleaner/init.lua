-- plugin-node-cleaner：节点净化器（on_nodes）
-- 用法：把整个目录复制到 <runtime_dir>/plugins/plugin-node-cleaner/ 后，在 设置 → 插件 点「刷新」
--
-- 契约（与 prism 源码逐条核对过，见 docs/PLUGIN-ARCHITECTURE.md §4.2、src/plugin/hooks.rs
-- 的 apply_nodes / nodes_from_json 与 src/nodes_union/catalog.rs）：
--   输入是「同一来源」（同一订阅或手动节点）的 mihomo proxy 数组，按来源分组调用，
--   ctx = { plugin_id, takeover = "none" }；必须返回节点数组或空表，返回别的类型整条链上
--   本插件被跳过；单次最多 4096 条；沙箱 8 MiB 内存、单次 3 秒。宿主拿到结果后还会统一做
--   空名兜底、保留名过滤与重名去重，界面与内核（Engine::build_spec）消费同一份 Node Catalog。
--
-- 本插件只读节点名，节点对象原样返回（server / port / password 等协议字段一个不动），做两件事：
--   1) 信息 / 广告假节点：剩余流量、套餐到期、到期时间、重置流量、官网、网址、客服、群组、
--      失联、更新订阅、距离下次重置…… 机场用这些名字放公告，进内核只会白占一个出站，
--      真选中它必然不通；
--   2) 高倍率节点：名字里写着大于 2.0 的倍率的（3x / 3.5x / [3x] / (3.0X) / 3倍 / 倍率:3），
--      跑起来一样耗流量，计费却是两倍以上。
--
-- 误杀防线（宁可漏杀，不可错杀 —— 一次写错的关键词表会让用户直接断网）：
--   - 倍率只认「数字 + x / × / 倍」与「倍率 / rate / ratio + 数字」，且倍率 token 两侧
--     必须是边界（紧贴 ASCII 字母 / 数字就不算）：3xiamen / v3x / 10x20 / 1080x1920 /
--     x264 都不是倍率，HK-01 / v2ray / 100M 也不是，2.0x 本身保留（阈值是「严格大于 2.0」）；
--   - 弱关键词（官网 / 网址 / 流量 / 到期 / 剩余 / 重置 / 更新 …）只在该名字「不像节点」时
--     才生效：带地区词（香港 / JP / US / 洛杉矶 …）、协议或线路词（IPLC / Vmess / Hy2 /
--     专线 / 解锁 …）或 HK-01 这类编号的名字一律保留；
--   - 过滤后一个节点都不剩时记一条 warn 并原样返回输入。宿主自己那层回退按整份目录判断，
--     本插件按单次调用判断，两层叠起来才真的兜得住；
--   - 整段逻辑 pcall 包住：非 table 输入、缺 name、name 不是字符串、夹杂非 table 条目
--     都只跳过这一条判断，绝不抛错、绝不让宿主整条链中断。
--
-- 幂等：只看名字，重复执行结果完全一致（宿主每次装配都会重跑，必须幂等）。

local PREFIX = "plugin-node-cleaner: "

-- 高倍率阈值：严格大于才剔除（2.0x 保留）
local HIGH_RATIO = 2.0
-- 浮点比较容差：2.0 与 2.0000001 这类二进制误差不该改变结论
local RATIO_EPSILON = 1e-9
-- 倍率的量级上限：机场倍率都在 0.1 ~ 100 之间，再大就不是倍率而是分辨率 / 编解码器代号
-- （x264 / x265）或端口号。这类数两侧都是边界（x264 左边是空格、右边是串尾），
-- 边界规则挡不住，只能靠量级排除；偏保守：认不出的倍率只是漏杀，不会误杀
local RATIO_MAX = 100
-- 日志里展示的节点名最多留几个字节（再按 UTF-8 边界回退，不留半个汉字）
local SAMPLE_BYTES = 32
-- 参与匹配的名字最多看前几个字节：真实节点名都在百字节内，超长名字只可能是畸形数据，
-- 不限制会让一次匹配变成几十 MB 的扫描，白吃 3 秒超时
local MAX_NAME_BYTES = 512

---------------------------------------------------------------------------
-- 关键词表
--
-- STRONG：只出现在公告 / 信息行里的固定说法，命中即剔除，不看有没有地区词。
-- WEAK  ：本身也可能出现在正常节点名里（「香港 | 官网专线」这种），只有名字
--         「不像节点」（见 node_marker）时才剔除。
-- 全部按小写比较：中文不受 string.lower 影响，英文统一小写。
---------------------------------------------------------------------------

local STRONG_MARKERS = {
  -- 流量 / 套餐
  "剩余流量", "剩余重置", "剩余天数", "剩余时间", "流量包", "流量重置", "重置流量",
  "距离下次重置", "距下次重置", "下次重置", "重置时间", "重置日期",
  "套餐到期", "套餐流量", "套餐剩余", "套餐重置",
  -- 到期
  "到期时间", "到期日期", "过期时间", "过期日期", "有效期",
  -- 更新 / 订阅
  "更新时间", "最后更新", "更新订阅", "更新地址",
  "订阅到期", "订阅过期", "订阅链接", "订阅地址", "订阅时间", "订阅流量",
  -- 公告 / 客服 / 加群
  "公告", "通知", "客服", "群组", "电报", "失联", "本站", "本店",
  "失效", "余额", "充值", "续费",
  "官网地址", "官方网址", "网站地址",
  -- 英文机场：同一批信息的英文写法
  "expire", "valid until", "days left", "traffic reset", "reset traffic",
  "remaining traffic", "remaining data", "official website", "official site",
  "customer service", "customer support", "not for sale",
  "t.me", "telegram", "subscribe", "subscription", "renew", "website",
  "purchase", "recharge",
}

local WEAK_MARKERS = {
  "官网", "网址", "官方", "流量", "剩余", "套餐", "到期", "过期", "重置", "更新",
  "天数", "日期", "时间",
  "入口", "邀请", "注册", "优惠", "折扣", "购买", "价格", "推广", "反馈", "联系",
  "地址", "邮箱", "邮件", "维护", "群",
  "traffic", "reset", "remaining", "official", "valid", "left", "days",
}

-- 地区词：出现任意一个就认为这是「真节点」，弱关键词不再生效
local REGION_WORDS = {
  -- 大中华
  "香港", "澳门", "台湾", "台北", "台中", "台南", "新竹", "高雄", "中国", "国内", "大陆",
  -- 亚太
  "日本", "东京", "大阪", "埼玉", "韩国", "首尔", "新加坡", "狮城",
  "马来西亚", "吉隆坡", "泰国", "曼谷", "越南", "胡志明", "河内", "菲律宾", "马尼拉",
  "印尼", "印度尼西亚", "雅加达", "柬埔寨", "缅甸", "老挝", "蒙古",
  "印度", "孟买", "巴基斯坦", "孟加拉", "哈萨克斯坦",
  "澳洲", "澳大利亚", "悉尼", "墨尔本", "布里斯班", "新西兰", "奥克兰",
  -- 北美 / 南美
  "美国", "洛杉矶", "圣何塞", "硅谷", "西雅图", "纽约", "达拉斯", "芝加哥", "迈阿密",
  "凤凰城", "波特兰", "亚特兰大", "拉斯维加斯", "加拿大", "多伦多", "温哥华", "蒙特利尔",
  "巴西", "圣保罗", "阿根廷", "智利", "墨西哥", "哥伦比亚", "秘鲁", "乌拉圭", "巴拉圭",
  -- 欧洲
  "英国", "伦敦", "德国", "法兰克福", "法国", "巴黎", "荷兰", "阿姆斯特丹",
  "俄罗斯", "莫斯科", "瑞士", "苏黎世", "瑞典", "挪威", "芬兰", "丹麦", "波兰", "捷克",
  "奥地利", "爱尔兰", "西班牙", "马德里", "意大利", "米兰", "葡萄牙", "土耳其",
  "伊斯坦布尔", "乌克兰", "罗马尼亚", "匈牙利", "希腊", "保加利亚", "塞尔维亚", "克罗地亚",
  "斯洛伐克", "斯洛文尼亚", "立陶宛", "拉脱维亚", "爱沙尼亚", "冰岛", "卢森堡", "马耳他",
  "塞浦路斯",
  -- 中东 / 非洲
  "阿联酋", "迪拜", "沙特", "以色列", "卡塔尔", "科威特", "巴林", "约旦", "黎巴嫩",
  "南非", "埃及", "尼日利亚", "肯尼亚", "摩洛哥",
  -- 内地城市（国内中转节点常用）
  "上海", "北京", "深圳", "广州", "杭州", "成都", "重庆", "武汉", "西安", "南京", "天津",
  "苏州", "青岛", "厦门", "长沙", "郑州", "合肥", "福州", "昆明", "大连", "沈阳", "哈尔滨",
  "济南", "南昌", "南宁", "贵阳", "石家庄", "太原", "兰州", "乌鲁木齐", "呼和浩特",
  "海口", "三亚", "宁波", "无锡", "温州", "东莞", "佛山", "珠海",
  -- 线路 / 用途词：机场不会把公告写成「专线」
  "专线", "中转", "直连", "家宽", "原生", "落地", "解锁", "流媒体", "游戏", "高速", "隧道",
}

-- 地区缩写：按「整词」比较，避免 customer 里的 us、progress 里的 ss 这种误判。
-- 故意不放 in / id / no / it / at / be / is / so 这类既是国家码又是英文常用词的两字母，
-- 也不放 gb（100GB 会被当成英国）。
local REGION_TOKENS = {
  hk = true, hkg = true, hkbn = true, hkt = true, pccw = true,
  tw = true, tpe = true,
  jp = true, jpn = true, tok = true, tyo = true, osa = true,
  kr = true, kor = true, icn = true,
  sg = true, sgp = true, mys = true, kul = true,
  th = true, tha = true, bkk = true,
  vn = true, vnm = true, sgn = true,
  ph = true, phl = true, mnl = true,
  au = true, aus = true, syd = true, mel = true, bne = true,
  nz = true, nzl = true, akl = true,
  uk = true, lhr = true,
  de = true, deu = true, fra = true, muc = true,
  fr = true, cdg = true,
  nl = true, nld = true, ams = true,
  ru = true, rus = true, mow = true,
  se = true, sto = true, osl = true,
  fi = true, hel = true, dk = true, cph = true,
  pl = true, waw = true, cz = true, prg = true, vie = true,
  ie = true, dub = true, bru = true,
  pt = true, lis = true, mil = true, rom = true,
  gr = true, ath = true, ua = true, kyiv = true,
  ro = true, buc = true, hu = true, bud = true, bg = true, sof = true,
  rs = true, beg = true, hr = true, zag = true, si = true, sk = true,
  ee = true, tll = true, lv = true, rix = true, lt = true, vil = true,
  tr = true, ist = true, ae = true, dxb = true, sa = true, ruh = true,
  il = true, tlv = true, eg = true, cai = true, za = true, jnb = true,
  ng = true, los = true, ke = true, nbo = true,
  br = true, gru = true, ar = true, bue = true, mx = true, mty = true,
  cl = true, scl = true, pe = true, lim = true,
  ca = true, can = true, yyz = true, yvr = true,
  us = true, usa = true, lax = true, sjc = true, sfo = true, sea = true,
  nyc = true, dfw = true, ord = true, atl = true, den = true, phx = true,
  pdx = true, las = true,
  cn = true,
}

-- 协议 / 线路缩写：同样是整词比较
local LINE_TOKENS = {
  iplc = true, iepl = true, bgp = true, cn2 = true, gia = true, gtt = true, gt = true,
  cmi = true, cug = true, cu = true, ct = true, cm = true, ntt = true, kddi = true,
  telstra = true, v6 = true, ipv6 = true, v4 = true, ipv4 = true,
  hy2 = true, hysteria = true, hysteria2 = true, vmess = true, vless = true,
  trojan = true, ss = true, ssr = true, v2ray = true, reality = true, tuic = true,
  wireguard = true, wg = true, socks = true, socks5 = true, shadowsocks = true,
  xtls = true, anytls = true, snell = true,
  quic = true, grpc = true, ws = true, tls = true, kcp = true, tcp = true, udp = true,
  relay = true, tunnel = true, premium = true, plus = true, pro = true, max = true,
  streaming = true, unlock = true, netflix = true, disney = true, chatgpt = true,
  openai = true, gemini = true, youtube = true, tiktok = true, spotify = true,
}

---------------------------------------------------------------------------
-- 小工具
---------------------------------------------------------------------------

local function log(level, message)
  if kite ~= nil and kite.log ~= nil then
    kite.log(level, PREFIX .. message)
  end
end

-- 纯文本子串匹配（不用模式，避免 % 之类的字符被当成元字符）
local function match_any(text, needles)
  for index = 1, #needles do
    local needle = needles[index]
    if string.find(text, needle, 1, true) ~= nil then
      return needle
    end
  end
  return nil
end

-- 按整词比较 ASCII 缩写
local function match_token(text, tokens)
  for token in string.gmatch(text, "%a+") do
    if tokens[token] then
      return token
    end
  end
  return nil
end

-- 归一：小写 + 全角 → 半角（只换这两个，够用且不会误伤中文）
local function normalize(name)
  local text = string.lower(name)
  text = string.gsub(text, "×", "x")
  text = string.gsub(text, "：", ":")
  return text
end

-- 日志里的短名：按字节截断后再退回 UTF-8 字符边界，不留半个汉字
local function short(text, limit)
  if #text <= limit then
    return text
  end
  local cut = string.sub(text, 1, limit)
  local byte = string.byte(cut, #cut)
  while byte ~= nil and byte >= 0x80 and byte < 0xC0 do
    cut = string.sub(cut, 1, #cut - 1)
    byte = string.byte(cut, #cut)
  end
  if byte ~= nil and byte >= 0xC0 then
    cut = string.sub(cut, 1, #cut - 1)
  end
  return cut .. "..."
end

-- 这个名字像不像一个真节点：地区词 / 协议词 / HK-01 这类编号，命中一个就算
local function node_marker(text)
  local word = match_any(text, REGION_WORDS)
  if word ~= nil then
    return word
  end
  local token = match_token(text, REGION_TOKENS)
  if token ~= nil then
    return token
  end
  token = match_token(text, LINE_TOKENS)
  if token ~= nil then
    return token
  end
  -- hk01 / HK-01 / Node1 / V2Ray 这类「字母 + 数字」编号：公告不会长这样。
  -- 注意 100GB 是「数字 + 字母」，不在此列。
  return string.match(text, "%a+[%-_]?%d")
end

-- 信息 / 广告假节点：命中返回命中词，否则 nil
local function dummy_match(text)
  local strong = match_any(text, STRONG_MARKERS)
  if strong ~= nil then
    return strong
  end
  local weak = match_any(text, WEAK_MARKERS)
  if weak ~= nil and node_marker(text) == nil then
    return weak
  end
  return nil
end

-- 名字里「关键词 + 数字」，中间只允许空白 / 冒号 / 等号 / 短横
local function number_after_word(text, word)
  local index = 1
  while true do
    local start, finish = string.find(text, word, index, true)
    if start == nil then
      return nil
    end
    local before = start > 1 and string.sub(text, start - 1, start - 1) or ""
    if string.match(before, "%a") == nil then
      local tail = string.sub(text, finish + 1)
      local digits = string.match(tail, "^[%s:=%-]+(%d*%.?%d+)")
      if digits == nil then
        digits = string.match(tail, "^(%d*%.?%d+)")
      end
      if digits ~= nil then
        return digits
      end
    end
    index = finish + 1
  end
end

-- 字节是不是 ASCII 字母 / 数字。%w 在 C locale 下就是 [0-9A-Za-z]，这里直接写字节区间，
-- 不赌宿主 Lua / Luau 的 locale 口径；>= 0x80 的字节是 UTF-8 多字节字符的一部分
-- （汉字 / 全角标点），一律算边界，「香港3x」「[x2]」「（3x）」因此能自然命中。
local function ascii_alnum_at(text, index)
  if index < 1 or index > #text then
    return false
  end
  local byte = string.byte(text, index)
  return byte ~= nil
    and ((byte >= 0x30 and byte <= 0x39) -- 0-9
      or (byte >= 0x41 and byte <= 0x5A) -- A-Z
      or (byte >= 0x61 and byte <= 0x7A)) -- a-z
end

-- 左侧边界：非 ASCII 字母 / 数字，而且不能是小数点。v1.5x 这种写法里，
-- 从 "." 后面起匹配会把 5 读成倍率（旧实现的漏洞），小数点是「数字内部」不算边界
local function ratio_boundary_left(text, index)
  if ascii_alnum_at(text, index) then
    return false
  end
  return string.sub(text, index, index) ~= "."
end

-- 倍率 token 的唯一入口：pattern 只捕获数字、且整个匹配区间就是 token 本身
-- （数字 + 符号 / 符号 + 数字 / 数字 + 倍）。两侧都必须是边界——紧贴 ASCII 字母或数字
-- 就说明这串东西不是倍率：
--   3xiamen（x 后面还有字母）· v3x / h264（数字前面是字母）· v1.5x（小数点后面不是新数字的起点）
--   10x20（10x 后面是数字）· 1080x1920（分辨率）· x264（两侧都是边界，靠 RATIO_MAX 的量级排除）
-- 放行的是空格、括号、标点、串首串尾与 CJK 字节：香港 3x / 香港3x / [x2] / (x1.5) / 3倍
local function scan_ratio(text, pattern, take)
  local index = 1
  while true do
    local start, finish, digits = string.find(text, pattern, index)
    if start == nil then
      return
    end
    if ratio_boundary_left(text, start - 1) and not ascii_alnum_at(text, finish + 1) then
      take(digits)
      index = finish + 1
    else
      -- 被边界挡掉时只挪一个字节：别把与它重叠的下一个 token 吞掉
      index = start + 1
    end
  end
end

-- 名字里的倍率：取所有写法里最大的那个数，没有则 nil
local function ratio_of(text)
  local best = nil
  local function take(digits)
    local value = tonumber(digits)
    -- 0 < n <= RATIO_MAX：0x 不是倍率，264 / 1080 这种量级也不是
    if value ~= nil and value > 0 and value <= RATIO_MAX
      and (best == nil or value > best) then
      best = value
    end
  end

  -- 自己再归一一次（小写 + × → x）：classify 已经归一过，重复一次不影响结果，
  -- 但让 ratio_of 单独调用时也认 3× / ×3 / 3X
  text = normalize(text)

  -- 3x / 3.5x / 3 x / 3×
  scan_ratio(text, "(%d*%.?%d+)%s*x", take)
  -- x3 / x 1.5 / ×3
  scan_ratio(text, "x%s*(%d*%.?%d+)", take)
  -- 3倍 / 3.5 倍
  scan_ratio(text, "(%d*%.?%d+)%s*倍", take)
  -- 倍率: 3 / rate 3.5 / ratio=2
  for _, word in ipairs({ "倍率", "rate", "ratio" }) do
    local digits = number_after_word(text, word)
    if digits ~= nil then
      take(digits)
    end
  end
  return best
end

-- 单条节点判定：返回 ("dummy", 命中词) / ("ratio", 倍率) / nil
local function classify(node)
  if type(node) ~= "table" then
    return nil
  end
  local name = node["name"]
  if type(name) ~= "string" then
    return nil
  end
  local text = #name > MAX_NAME_BYTES and string.sub(name, 1, MAX_NAME_BYTES) or name
  text = normalize(text)
  local dummy = dummy_match(text)
  if dummy ~= nil then
    return "dummy", dummy
  end
  local ratio = ratio_of(text)
  if ratio ~= nil and ratio > HIGH_RATIO + RATIO_EPSILON then
    return "ratio", ratio
  end
  return nil
end

---------------------------------------------------------------------------
-- 主流程
---------------------------------------------------------------------------

local function apply(nodes)
  local kept = {}
  local total, dropped_dummy, dropped_ratio = 0, 0, 0
  local dummy_sample, ratio_sample = nil, nil

  for _, node in ipairs(nodes) do
    total = total + 1
    local kind, detail = classify(node)
    if kind == nil then
      -- 判断不了的（非 table、缺 name、name 不是字符串）一律保留：宿主有自己的校验，
      -- 本插件只负责「认得出的假节点」，不替宿主做丢弃决定
      kept[#kept + 1] = node
    elseif kind == "dummy" then
      dropped_dummy = dropped_dummy + 1
      if dummy_sample == nil and type(node["name"]) == "string" then
        dummy_sample = short(node["name"], SAMPLE_BYTES)
      end
    else
      dropped_ratio = dropped_ratio + 1
      if ratio_sample == nil and type(node["name"]) == "string" then
        ratio_sample = short(node["name"], SAMPLE_BYTES)
      end
    end
  end

  -- 空输入：原样返回（宿主本来就不会空组调钩子，这里只是兜一层）
  if total == 0 then
    return nodes
  end

  -- 空结果回退：全被过滤光时退回原始列表，写错的规则不该让用户断网
  if #kept == 0 then
    log(
      "warn",
      "过滤后一个节点都不剩（输入 " .. total .. " 个），已原样返回；请检查过滤规则是否误杀"
    )
    return nodes
  end

  if dropped_dummy + dropped_ratio == 0 then
    return nodes
  end

  -- 不用 string.format("%d")：Luau 与 Lua 5.1 对浮点整数的处理口径不同，拼接更稳
  local dropped = dropped_dummy + dropped_ratio
  local detail = "剔除 " .. dropped .. "/" .. total .. " 个节点（信息假节点 "
    .. dropped_dummy .. " · 高倍率 " .. dropped_ratio .. "）"
  local sample = dummy_sample or ratio_sample
  if sample ~= nil then
    detail = detail .. "，例如「" .. sample .. "」"
  end
  log("info", detail)
  return kept
end

local function on_nodes(nodes, ctx)
  local kind = type(nodes)
  if kind ~= "table" then
    log("warn", "on_nodes 收到 " .. kind .. " 输入，原样返回")
    return nodes
  end
  -- 任何意外形状都在这里收口：宿主拿到的是原始节点，最坏情况只是本插件不生效
  local ok, result = pcall(apply, nodes)
  if not ok then
    log("warn", "on_nodes 跳过：" .. tostring(result))
    return nodes
  end
  return result
end

return { on_nodes = on_nodes }
