# Mihomo 多源去重规则集 (Auto-Generated Release Branch)

- **最近自动构建时间**: `2026-12-12 18:38:01 UTC+8`
- **上游数据源**: `MetaCubeX/meta-rules-dat` + `Loyalsoldier/clash-rules` + `VPSDance/ai-proxy-rules` + `Aethersailor` + `DustinWin` + `SukkaW` + `gaoyifan/china-operator-ip` + `blackmatrix7` + `custom/` 个人规则（纯分流无去广告）
- **去重算法**: 父子域名后缀树剪枝（`+.example.com` 自动剔除多余子域名，原生兼容多级通配符）+ IPv4/IPv6 相邻与重叠 CIDR 子网合并 + 拓扑依赖跨集合防污染剥离

## 构建统计明细

| 规则文件 | 类型 | 合并前总条数 | 去重后条数 (精简数) | 产物大小 |
| :--- | :--- | ---: | ---: | ---: |
| `direct.yaml` | `classical` | 9 | **9** (-0) | 393 B |
| `proxy.yaml` | `classical` | 0 | **0** (-0) | 74 B |
| `gemini.yaml` | `classical` | 103 | **53** (-50) | 2.1 KB |
| `ai.yaml` | `classical` | 564 | **280** (-284) | 9.3 KB |
| `httpdns.mrs` / `.yaml` | `domain` | 75 | **53** (-22) | 827 B (`.mrs`) |
| `fakeip-filter.mrs` / `.yaml` | `domain` | 956 | **578** (-378) | 5.1 KB (`.mrs`) |
| `private.mrs` / `.yaml` | `domain` | 132 | **132** (-0) | 781 B (`.mrs`) |
| `google.mrs` / `.yaml` | `domain` | 1764 | **880** (-884) | 7.4 KB (`.mrs`) |
| `category-ntp.mrs` / `.yaml` | `domain` | 195 | **155** (-40) | 1.1 KB (`.mrs`) |
| `pt-tracker.mrs` / `.yaml` | `domain` | 507 | **401** (-106) | 4.2 KB (`.mrs`) |
| `games-cn.mrs` / `.yaml` | `domain` | 446 | **412** (-34) | 3.5 KB (`.mrs`) |
| `apple-cn.mrs` / `.yaml` | `domain` | 467 | **248** (-219) | 2.3 KB (`.mrs`) |
| `microsoft-cn.mrs` / `.yaml` | `domain` | 189 | **189** (-0) | 1.9 KB (`.mrs`) |
| `telegram.mrs` / `.yaml` | `domain` | 45 | **27** (-18) | 337 B (`.mrs`) |
| `apple.mrs` / `.yaml` | `domain` | 1673 | **1359** (-314) | 14.0 KB (`.mrs`) |
| `dev.mrs` / `.yaml` | `domain` | 801 | **639** (-162) | 6.2 KB (`.mrs`) |
| `scholar.mrs` / `.yaml` | `domain` | 697 | **491** (-206) | 4.9 KB (`.mrs`) |
| `microsoft.mrs` / `.yaml` | `domain` | 782 | **530** (-252) | 5.6 KB (`.mrs`) |
| `non-cn.mrs` / `.yaml` | `domain` | 32130 | **26819** (-5311) | 190.5 KB (`.mrs`) |
| `cn.mrs` / `.yaml` | `domain` | 6571 | **4731** (-1840) | 28.9 KB (`.mrs`) |
| `lanip.mrs` / `.yaml` | `ipcidr` | 56 | **28** (-28) | 236 B (`.mrs`) |
| `httpdns-ip.mrs` / `.yaml` | `ipcidr` | 41 | **41** (-0) | 276 B (`.mrs`) |
| `telegramip.mrs` / `.yaml` | `ipcidr` | 38 | **13** (-25) | 152 B (`.mrs`) |
| `cnip.mrs` / `.yaml` | `ipcidr` | 16285 | **5428** (-10857) | 24.2 KB (`.mrs`) |
