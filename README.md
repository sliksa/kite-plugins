# kite-plugins

Kite 官方外置 Luau 插件市场。本仓库存放官方插件与市场索引 `index.json`，Kite 应用内的插件市场从这里拉取索引、校验每个文件的 SHA256 后安装。

## 插件清单

| 插件 | 名称 | 版本 | 分类 | 用途 |
| --- | --- | --- | --- | --- |
| plugin-ai-probes | AI 与流媒体解锁探测 | 1.0.0 | 探测 | OpenAI / Claude / Gemini 的 API 区域判定，Netflix、Disney+、Prime Video、HBO Max、Apple TV+ 的落地可达性探测 |
| plugin-auto-fastest | 智能优选 | 1.0.1 | 调度 | `on_tick` 定时测速、失败熔断与自动切换 PROXY 组最快节点 |
| plugin-fast-dns | 极速分流与 DNS | 1.1.1 | 分流与 DNS | 提速国内引导/直连 DNS 并优化 Steam/Apple 解析，补充局域网与国内镜像直连规则 |
| plugin-node-cleaner | 节点净化器 | 1.0.1 | 净化 | 在 `on_nodes` 里剔除机场信息/广告假节点与高倍率节点，真节点一律保留 |
| plugin-smart-routing | 晚高峰智能路由 | 1.0.1 | 调度 | 19:30–00:30 实测 QUIC 门禁后热切换流媒体与静态资源 |

版本以 `index.json` 为准，上表为索引当前值。

## 安装

在 Kite 应用内打开侧栏「插件」页，进入插件市场即可浏览、安装、升级与卸载官方插件；安装前会展示插件声明的权限（代理控制 / 域名白名单）。

手动安装：把 `plugins/<id>` 目录复制到运行时插件目录 `plugins/<id>`，再到侧栏「插件」页刷新并启用。目录名必须与 `plugin.json` 的 `id` 完全一致。

## 插件契约

插件的钩子、Host API、沙箱限制与权限模型见 Kite 源码仓库的 `docs/PLUGIN-ARCHITECTURE.md`（源码仓库为私有）。所有插件共用同一套 Luau 沙箱：内存与单次调用时长受限，网络与代理控制按 `http_allow` / `proxy_control` 白名单放行。
