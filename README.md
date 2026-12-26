# Mihomo 多源去重规则集 (Auto-Generated Release Branch)

- **最近自动构建时间**: `2026-12-26 08:18:34 UTC+8`
- **上游数据源**: `MetaCubeX/meta-rules-dat` + `Loyalsoldier/clash-rules` + `VPSDance/ai-proxy-rules` + `Aethersailor` + `DustinWin` + `SukkaW` + `gaoyifan/china-operator-ip` + `blackmatrix7` + `custom/` 个人规则（纯分流无去广告）
- **去重算法**: 父子域名后缀树剪枝（`+.example.com` 自动剔除多余子域名，原生兼容多级通配符）+ IPv4/IPv6 相邻与重叠 CIDR 子网合并 + 拓扑依赖跨集合防污染剥离

## 构建统计明细

| 规则文件 | 类型 | 合并前总条数 | 去重后条数 (精简数) | 产物大小 |
| :--- | :--- | ---: | ---: | ---: |
| `direct.yaml` | `classical` | 9 | **9** (-0) | 393 B |
| `proxy.yaml` | `classical` | 0 | **0** (-0) | 74 B |
| `gemini.yaml` | `classical` | 122 | **64** (-58) | 2.6 KB |
| `ai.yaml` | `classical` | 754 | **415** (-339) | 14.0 KB |
| `httpdns.mrs` / `.yaml` | `domain` | 74 | **53** (-21) | 827 B (`.mrs`) |
| `fakeip-filter.mrs` / `.yaml` | `domain` | 929 | **556** (-373) | 5.0 KB (`.mrs`) |
| `private.mrs` / `.yaml` | `domain` | 132 | **132** (-0) | 781 B (`.mrs`) |
| `google.mrs` / `.yaml` | `domain` | 1654 | **884** (-770) | 7.4 KB (`.mrs`) |
| `category-ntp.mrs` / `.yaml` | `domain` | 195 | **155** (-40) | 1.1 KB (`.mrs`) |
| `pt-tracker.mrs` / `.yaml` | `domain` | 514 | **409** (-105) | 4.3 KB (`.mrs`) |
| `games-cn.mrs` / `.yaml` | `domain` | 452 | **413** (-39) | 3.5 KB (`.mrs`) |
| `apple-cn.mrs` / `.yaml` | `domain` | 469 | **249** (-220) | 2.3 KB (`.mrs`) |
| `microsoft-cn.mrs` / `.yaml` | `domain` | 189 | **189** (-0) | 1.9 KB (`.mrs`) |
| `telegram.mrs` / `.yaml` | `domain` | 45 | **27** (-18) | 337 B (`.mrs`) |
| `apple.mrs` / `.yaml` | `domain` | 1668 | **1359** (-309) | 14.0 KB (`.mrs`) |
| `dev.mrs` / `.yaml` | `domain` | 835 | **676** (-159) | 6.5 KB (`.mrs`) |
| `scholar.mrs` / `.yaml` | `domain` | 696 | **491** (-205) | 4.9 KB (`.mrs`) |
| `microsoft.mrs` / `.yaml` | `domain` | 735 | **532** (-203) | 5.6 KB (`.mrs`) |
| `non-cn.mrs` / `.yaml` | `domain` | 31816 | **26918** (-4898) | 191.0 KB (`.mrs`) |
| `cn.mrs` / `.yaml` | `domain` | 9677 | **6434** (-3243) | 40.6 KB (`.mrs`) |
| `lanip.mrs` / `.yaml` | `ipcidr` | 56 | **28** (-28) | 236 B (`.mrs`) |
| `httpdns-ip.mrs` / `.yaml` | `ipcidr` | 41 | **41** (-0) | 276 B (`.mrs`) |
| `telegramip.mrs` / `.yaml` | `ipcidr` | 37 | **13** (-24) | 152 B (`.mrs`) |
| `cnip.mrs` / `.yaml` | `ipcidr` | 16572 | **5397** (-11175) | 24.1 KB (`.mrs`) |
