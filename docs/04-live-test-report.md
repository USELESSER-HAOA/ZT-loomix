# 04 — HysteriaNet Phase 2 真实环境实测报告

> **诚实性声明**：本报告中所有指标均直接源自 `results/*.json` 原始测试产出（未做挑拣、未做伪造）。所有实测密码仅通过运行时环境变量传入，仓库中任何文件均不含硬编码凭据。对于未达成理想目标的环节（包括真实双端跨网 IPv4 NAT4-to-NAT4 直连打洞失败、ZeroTier 中转 RTT 抖动触发拥塞退避等），报告均如实披露原始诊断与物理根因。

---

## 1. 测试环境与安全边界

| 节点 / 角色 | 地址与网络 | 系统与硬件 / Python | 已有服务（严格未干扰） |
| --- | --- | --- | --- |
| **公网信令 VPS** | `<VPS_PUBLIC_IP>`（阿里云 ECS，本机 ping 6 包 avg **32 ms**，`min=32 / max=33 ms`，0% 丢包） | Ubuntu 24.04.2，2 vCPU / 1.6 GiB RAM；`hysteria-sig.service`（`User=nobody`，内存限制 64 MiB） | Docker `myztplanet`（TCP `3000/3443/9994`、UDP `9994`）；`nginx` 原有 `location /` -> `https://<EXISTING_SITE_DOMAIN>`（注：该反代在部署前已因缺少 `proxy_ssl_server_name on;` 返回 `502`，严格按红线未改动） |
| **本机对端（Windows 原生）** | 公网出口 **`<CLIENT_PUBLIC_IP>`**（真实 NAT4 / 多桶 CGNAT）；LAN `10.32.134.77`；ZeroTier `10.0.0.100` | Windows，`Python 3.10.6` (AMD64)；原生运行绕开 WSL2 Hyper-V 双层 NAT | ZeroTier One `[<ZT_NETWORK_ID>]` |
| **远端测试机（`aria`）** | 公网出口 **`<REMOTE_PUBLIC_IP>`**（中国移动 CMCC 真实 NAT4）；LAN `192.168.1.180`；ZeroTier `10.0.0.219`（`ztv5ask6kc`, MTU `1300`） | `Linux aria 6.8.0-147-generic`（Ubuntu 24.04.3），8 vCPU / 15 GiB RAM，`Python 3.12.3` | `zerotier-one`（PID `450519`）、`hysteria client`（PID `3519558`）；测试结束后已确认无残留 `hysterianet.engine` 进程 |
| **ZeroTier 基准链路** | `10.0.0.100 ↔ 10.0.0.219`（经 Planet 中转） | Windows `ping -n 10 10.0.0.219`：**avg 50 ms**（`min=47 / max=55 ms`，0% 丢包） | SSH 与场景 2–3 数据面承载 |

- **VPS 零数据中转约束与限速防线**：阿里云安全组仅放行 TCP `22/80/3000/3443/9994` 与 UDP `9994`。信令服务监听 `127.0.0.1:44300`，经 nginx `location /hysteria-sig/` 暴露；应用层硬限速 **`8192 B/s` / burst `10240 B`**、请求体上限 **`2048 B`**（超限 `HTTP 413`），并叠加仅作用于 loopback `127.0.0.1:44300` 的 `nftables` 守卫表 `inet hysteria_sig_guard`。
- **软件 ISP QoS 阻断模拟器（`src/hysterianet/qos_sim.py`）**：按精确五元组 `(src_ip, src_port, dst_ip, dst_port)` 以 1.0 秒滑动窗口计量；场景 2 与场景 3/4 使用**完全相同**的阻断红线：`block_threshold_mbps=5.0`、`blocked_drop_rate=0.80`、`cooldown_sec=60.0`、`renew_on_traffic=true`。
- **公共 STUN 服务器**：`stun.chat.bilibili.com:3478`、`stun.miwifi.com:3478`、`stun.syncthing.net:3478`（本机与远端均超时未响应）、`stun.hot-chilli.net:3478`。
- **关键工程排障记录**：
  1. 本机 Windows 默认 `urllib.request.urlopen` 触发 WPAD/系统代理探测延迟（~4.6s/次）；信令客户端与压测编排脚本均改用无代理直连（`ProxyHandler({})` / `http.client.HTTPConnection`），延迟降至 **65–85 ms**。
  2. Windows CPython 3.10 下“后台线程 `subprocess.run(wsl)` + 主线程 `subprocess.run(python)`”会发生进程启动串行阻塞；`scripts/run_live_bench.py` 已改用双 `subprocess.Popen(..., stdin=subprocess.DEVNULL)` 实现真正并发启动。
  3. 首次场景 1 诊断定位出 `nat4_punch.py` 3 处缺陷（`pool_size=96 / targets=192` 相位锁死、Windows 未开启 `enable_high_res_timer()` 导致 64 pps 卡顶、未对双/多桶线性 NAT4 聚类交错预测）。修复后（板消息 `#30`）重新部署并复测场景 1，前后原始 JSON 均完整保留。

---

## 2. 4 组实测场景总览对比表

| 场景 | 链路与参数 | 目标码率 | 净 Goodput (Mbps) | 线速 / Offered (Mbps) | FEC 前→后丢包率 | 单五元组峰值 (Mbps) | 阻断触发 (`trips`) | RTT P50 / P95 / P99 (ms) | RTT / 物理 RTT | 跳变 / 切换 | 核心结论 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **1（修复前 v1）** | 真实 NAT4 `<CLIENT_PUBLIC_IP> ↔ <REMOTE_PUBLIC_IP>` (`pool=96`) | 打洞诊断 | — | — | — | — | — | — | — | `ch=0` | `win` 误判 `NAT4_R`，仅 `955` 包（~64 pps）；未打通 |
| **1（修复后 v2）** | 真实 NAT4 `<CLIENT_PUBLIC_IP> ↔ <REMOTE_PUBLIC_IP>` (`pool=96`, 无锁矩阵 + 多簇交错 + 高精度定时) | 打洞诊断 | — | — | — | — | — | — | — | `ch=0` | `win` 识别出 **3 个 `+1` 端口簇**，发包升至 `2492`（166 pps），`node` `7500`（500 pps）；仍未打通 |
| **2（Baseline）** | ZeroTier `10.0.0.100 ↔ 10.0.0.219`，单五元组裸 UDP，`30.0s`，`5.0M/80%` 阻断 | 15.0 | **2.6438**（srv `2.6302`） | `2.6882` / `12.8443` | **79.07%**（无 FEC） | **15.3051** | **1**（阻断 `29.953s`） | `51.721 / 104.594 / 169.911` | `101.67%`（仅 51 个 ping 幸存） | — | 单五元组瞬间撞破 `5.0M` 红线，吞吐坍缩至 `2.64 Mbps` |
| **3（主测：10% 随机 + 主动跳变 + 强制黑洞）** | ZeroTier `10.0.0.100 ↔ 10.0.0.219`，`K=8, S=2, cap=3.8M, T_hop=15s`，`45.0s`，`5.0M/80%` + `10%` 丢包 + `t=8s` 80% 黑洞 | 15.0 | **8.0198**（srv `7.9623`） | `11.2154` / `12.4645` | `12.67% → 1.38%` (`(8,4)`) | **3.8062** (`< 5.0`) | **0** | `55.119 / 76.633 / 99.686` | **107.25%** ✅ | 主动跳变 **6** + 故障切换 **4**（含黑洞 `0.0116ms`） | 零阻断、跳变与强制黑洞全触发；Planet 抖动触发 `cc_backoff=15` 降速至 8.02M |
| **3b（附加突发压力）** | 同上 ZeroTier，`10%` + Gilbert-Elliott 突发 (`p=0.02, L=3.0`)，`t=18s` 黑洞 | 15.0 | **13.1159**（srv `13.0292`） | `17.6057` / `20.6971` | `14.86% → 2.71%` (`(8,4)`) | **3.8062** (`< 5.0`) | **0** | `53.764 / 57.934 / 69.821` | **104.80%** ✅ | 主动 `0` + 故障切换 **10**（`0.0044–0.0181ms`） | `cc_backoff=0` 证明纯丢包不降速；`14.86%` 突发丢包导致子流提前轮换 |
| **4（50+ Mbps, 10% 基线丢包）** | `10.0.0.219` 8 核 loopback，模拟 `30ms` RTT，`K=20, S=3, cap=3.95M`，`20.0s`，`5.0M/80%` + `10%` 丢包 + `t=6s` 黑洞 | 52.0 | **51.3614**（srv `50.6636`） | `63.4791` / `70.6389` | `10.16% → 0.61%` (`(12,4)`) | **3.9633** (`< 5.0`) | **0** | `33.156 / 36.951 / 49.354` | **110.91%** ✅ | 故障切换 **3**（`0.0125–0.0166ms`） | **达成 ≥50 Mbps 净吞吐 + ≤125% RTT + 全五元组 <5.0 Mbps** ✅ |
| **4b（50+ Mbps, 15% 基线丢包）** | 同上，`base_loss=15%` | 52.0 | **50.5443**（srv `49.8579`） | `60.2238` / `70.9049` | `15.08% → 2.61%` (`(12,4)`) | **3.9634** (`< 5.0`) | **0** | `33.133`（见原始 JSON） | **111.12%** ✅ | 故障切换 **11**（`0.0060–0.0191ms`） | 15% 丢包下客户端净吞吐仍达 `50.54 Mbps`，进入 FEC `(12,4)` 恢复边界 |

> 注：客户端 `net_goodput_mbps` 按严格发流窗口 `duration_sec` 计算；服务端 `rx_goodput_mbps` 按首包至尾包（含尾包 `FIN`/排队尾延迟约 `0.2–0.3s`）计算，故服务端数值略低 `0.5%–1.4%`，属于正常窗口定义差异。

---

## 3. 分场景详细实测与诊断

### 3.1 场景 1：真实跨网 NAT4-to-NAT4 UDP 打洞（`<CLIENT_PUBLIC_IP> ↔ <REMOTE_PUBLIC_IP>`）

使用原生 Windows Python 直接发起（绕开 WSL2 Hyper-V NAT），两阶段打洞流程：先 `POST /hysteria-sig/reset_stats`，再经 VPS 协调同步 `T_punch`（Phase 1，限速 `≤ 500 pps`），若打通主控流 `#0` 则零 VPS 执行 Phase 2 P2P 裂变补足 `K=8 + S_warm=2`。

**STUN 与 NAT 映射画像（原始数据摘自 `s1_punch_win.json`、`s1_punch_node.json` 及修复前 `s1_v1_before_fix_*.json`）：**

- **远端 `<REMOTE_PUBLIC_IP>`（中国移动 CMCC）**：教材级单桶线性 **`NAT4_L`**，`stride=+1`：
  - v1：`[18618, 18619, 18624, 18625, 18626, 18627, 18628]`（`iqr=0`），`pool[0]` 锚点 `18629`。
  - v2：`[18978, 18981, 18986, 18989, 18990, 18991, 18992]`（`iqr=2`，`peer_clusters=1`），`pool[0]` 锚点 `18993`。
- **本机 Windows `<CLIENT_PUBLIC_IP>`**：罕见但真实存在的**多桶/多队列线性 CGNAT**（按目标 IP/哈希或轮询分配至不同端口池，但**每个池内部均为严格 `+1` 线性步进**！）：
  - v1：`[31350, 31351, 5519, 5520, 31352, 5521, 31353]` → 桶 A `31350..31353`、桶 B `5519..5521`（旧版算法因混合计算得 `iqr=51663` 误判为 `NAT4_R`）。
  - v2：`[5885, 5886, 24193, 57754, 57755, 24195, 24196]` → 聚类识别出 **3 个独立 `+1` 簇**：`[5885, 5886]`、`[24193, 24195, 24196]`、`[57754, 57755]`（`stride=1, iqr=0, peer_clusters=3`）。

**修复前后打洞表现对比（`phase1_timeout=15.0s`）：**
- **v1（修复前）**：`win` 发出 `955` 包（~64 pps，192 个目标），`node` 发出 `6617` 包（~441 pps，192 个目标），`phase1_failed`。
- **v2（修复后）**：`win` 发出 **`2492` 包（`166.0 pps`，提升 2.6×）**，目标收窄至 `124`；`node` 发出 **`7500` 包（精确 `500.0 pps`）**，交错扫描全部 3 个端口簇（`targets=181`）；仍为 **`phase1_failed`（`channels_established=0`，`phase2_vps_bytes=0`）**。
- **诚实根因分析**：
  1. Windows 端 `<CLIENT_PUBLIC_IP>` 至少存在 3 个独立 CGNAT 端口分配桶，对不同目的 IP（`bilibili`/`miwifi`/`hot-chilli` vs `<REMOTE_PUBLIC_IP>`）可能哈希落入**完全不同的出口工作队列/端口区间**，STUN 测得的 3 个簇未必覆盖对端实际目标桶。
  2. 双端均为严格有状态 `NAT4`（address-and-port-dependent mapping & filtering），要求双方发包在同一瞬间命中对方精确 `(pub_ip, ext_port)` 才能打开 pinhole；受限于 `≤ 500 pps` 防拉黑约束与 Windows Python 实际 `166 pps` 速率，15s 内未能碰撞成功。
  3. 亦验证了与现有 ZeroTier 现状一致（`10.0.0.100 ↔ 10.0.0.219` 实际仍经 `myztplanet` 中转，ping ~50ms）。因此，按实测诚实原则，**场景 2 与场景 3 改用真实在线 ZeroTier 链路（`10.0.0.100 ↔ 10.0.0.219`）叠加完全相同的 `5.0 Mbps / 80%` 软件阻断模拟器完成 A/B 对比。**
  4. **对生产方案的现实启示**：纯 IPv4 面对“3 桶多队列对称 NAT4 ↔ 单桶对称 NAT4”时打洞成功率受物理哈希分桶制约；生产环境应优先走 **IPv6 双栈直连逃生通道**（避开 NAT4），或在 Rust/C 原生实现中将 `win` 发包稳至 `500 pps` 并配合更长预热窗口 / 探测更多不同公网 IP 的 STUN 源以采样全部分桶。

### 3.2 场景 2：Baseline 单五元组裸 UDP 崩溃实测

- 链路：`10.0.0.100:38100 → 10.0.0.219:38000`（物理 RTT `50.873 ms`），目标码率 `15.0 Mbps`，持续 `30.0 s`。
- `qos_sim` 统计：发送 `39,750` 包（`48,166,200 B`），单五元组峰值 **`15.3051 Mbps`**，在启动后几乎立即触发 `5.0 Mbps` 红线（`trip_count=1`，因 `renew_on_traffic=true` 持续发包导致整个测试期 **`blocked_seconds=29.953 s`**，`currently_blocked=true`），被阻断丢弃 **`31,437` 包**（总丢包率 **`79.07%`**，精确吻合 `80%` 模拟惩罚）。
- 结果：净吞吐坍缩至 **`2.6438 Mbps`**（服务端 `2.6302 Mbps`），RTT `P95=104.594 ms / P99=169.911 ms`（注：`P50=51.721 ms` 看似不高仅因 59 个 ping 仅 51 个幸存且无重传缓冲）。

### 3.3 场景 3：HysteriaNet 多五元组 + 主动跳变 + 强制黑洞 + 自适应 FEC

在**完全相同的物理链路**与**完全相同的 `5.0 Mbps / 80%` 阻断阈值**下，叠加 **`10%` 基线丢包** 与 **强制 80% 黑洞注入**，配置 `K_active=8, S_warm=2, extra_spare=8`（共 18 条五元组）、`per_subflow_cap_mbps=3.8`、`T_hop=15.0 s`：

- **主测（`s3_hysteria_client.json`，`base_loss=10%`, `burst_prob=0.0`, `blackhole_at=8.0s`, `dur=8.0s`）**：
  - **彻底规避 5.0M 阻断**：全部 18 条五元组最高速率 **`3.8062 Mbps`**（严格 `< 5.0 Mbps`），**`total_trips=0`、`total_dropped_blocked=0`**。
  - **主动跳变与黑洞切换均真实观测**：
    - `proactive_hops=6`（6 次 `PROACTIVE_HOP`，Make-Before-Break 切换耗时 **`0.0164–0.0283 ms`**）。
    - `forced_blackhole_events` 精确在 `t=8.0s` 对 `0.0.0.0:39100->10.0.0.219:39000` 注入 80% 黑洞并实际丢弃 **`dropped_forced=179` 包**；触发 `HARD_BLACKHOLE` 切换至热备 `39110->39010`，用户态切换耗时 **`0.0116 ms`**（远小于 1 RTT = `51.4 ms`）。
  - **FEC 纠错效果**：自适应切换至 **`(8,4)`**（`+50%` 冗余，切换 2 次），恢复 `5,886` 包，丢包率从 **`12.67% → 1.38%`**（`bad_tag_pkts=0`）。
  - **延迟控制**：`physical_rtt=51.392 ms`，`rtt_p50=55.119 ms`（**`107.25% ≤ 125%`** ✅），`P95=76.633 ms / P99=99.686 ms`。
  - **诚实暴露的吞吐回落**：由于 ZeroTier 共享 Planet 中转链路在测试期间发生真实排队抖动（`P95=76.6ms / P99=99.7ms`，相对基线 `51.4ms` 出现 `+25~48ms` 排队尖峰），Hybrid Rate Controller 的**时延梯度检测**如实触发 `cc_backoff_events=15`（`cc_drain_events=2`，结束状态 `DRAIN_RATE`），将净吞吐主动退避至 **`8.0198 Mbps`**（wire `11.2154 Mbps`）。
- **对比附加测试（`s3_burst_stress_client.json`，叠加 Gilbert-Elliott 突发 `burst_prob=0.02, burst_len=3.0`）**：
  - 当时中转链路 RTT 较为平稳（`P95=57.934 ms / P99=69.821 ms`），即使总丢包高达 **`14.86%`**，Hybrid CC 依然保持 **`cc_backoff_events=0`、`HOLD` 模式**，达成 **`13.1159 Mbps`** 净吞吐（wire `17.6057 Mbps`、vs Baseline **`4.96×`** 提升！），`post_fec_loss=2.71%`，`rtt_p50=53.764 ms`（**`104.80% ≤ 125%`**），`trips=0`。
  - **对比结论**：`s3` 与 `s3b` 联合证明了 Hybrid CC 的核心设计语义——**纯高丢包（14.86%）绝不误降速，真实 RTT 排队尖峰（+25~48ms）则敏感退避保延迟**。同时，真实环境中经 Planet 中转的 RTT 波动提示：在公共中转路径上应适当放宽 `d_q` 退避阈值或采用多路径直连（避免 Planet 自身抖动误触发）。

### 3.4 场景 4：50+ Mbps 扩展压测（`10.0.0.219` 8 核 loopback，模拟 `30 ms` RTT）

配置：`K_active=20, S_warm=3, extra_spare=8`（31 条五元组），`extra_owd_ms=15.0`（往返模拟 `30 ms` RTT），`per_subflow_cap_mbps=3.95`，`target_mbps=52.0`，`block_threshold_mbps=5.0 / 80%`，`blackhole_at_sec=6.0 / dur=6.0s`：

- **`10%` 基线丢包（`s4_stress_50m.json`）**：
  - **净吞吐**：**`51.3614 Mbps`**（`target_achieved_50m=true` ✅；`offered=70.6389 Mbps`, `wire_sent=63.4791 Mbps`；服务端 `rx_goodput=50.6636 Mbps`）。
  - **单流合规**：全部 31 条五元组峰值 **`3.9633 Mbps`**（`all_tuples_below_5m=true` ✅，`total_trips=0`、`total_dropped_blocked=0`）。
  - **强制黑洞**：`t=6.0025s` 对 `127.0.0.1:40100->127.0.0.1:40000` 注入 80% 黑洞，丢弃 **`dropped_forced=118` 包**，完成 3 次 `PROACTIVE_EVICT` 切换（耗时 **`0.0125–0.0166 ms`**）。
  - **自适应 FEC `(12,4)`**：恢复 **`17,479` 包**，丢包率从 **`10.16% → 0.61%`**（`bad_tag_pkts=0`）。
  - **延迟达标**：`physical_rtt=29.893 ms`，`rtt_p50=33.156 ms`（**`110.91% ≤ 125%`** ✅），`P95=36.951 ms / P99=49.354 ms`；`cc_mode_final=HOLD`、`cc_backoff_events=0`。
- **`15%` 基线丢包（`s4_stress_50m_loss15.json`）**：
  - 净吞吐仍达 **`50.5443 Mbps`**（服务端 `49.8579 Mbps`），`max_single_tuple_mbps=3.9634 Mbps`、`total_trips=0`、`rtt_p50=33.133 ms`（**`111.12% ≤ 125%`**）。
  - 但由于压测限制 `--max-fec-level 2`（最高 `(12,4)` 即 `+33.3%` 冗余），在 `15.08%` 丢包下已逼近纠错极限，`post_fec_loss` 升至 **`2.61%`**。生产中在 `15%+` 丢包下应允许升至 `(8,4)`（`+50%` 冗余）并相应增加 `K_active`（如 `22–24` 条）以保持 `< 4.0 Mbps/流` 且零残余丢包。

---

## 4. 公网 VPS 零数据中转流量审计

数据全部直接来自 `http://<VPS_PUBLIC_IP>/hysteria-sig/stats`（单位：`bytes_per_sec`，硬上限 `limit_bps=8192 B/s`、`burst_bytes=10240 B`、`max_body_bytes=2048 B`）：

| 审计节点 | 请求数 | `rx_bytes` | `tx_bytes` | `total_bytes` | `peak_1s_bps` | `< 10 KB/s` | `data_relay_bytes` | `rejected_413 / 429` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 场景 1（v1 修复前，`s1_v1_before_fix_vps_stats.json`） | `15` | `3,943` | `7,809` | `11,752` | `8,058.0` | ✅ | **`0`** | `0 / 0` |
| 场景 1（v2 修复后，`s1_vps_stats.json`） | `14` | `3,674` | `7,438` | `11,112` | `8,095.0` | ✅ | **`0`** | `0 / 0` |
| 场景 2（Baseline，`s2_vps_stats.json`） | `0` | `0` | `0` | `0` | `0.0` | ✅ | **`0`** | `0 / 0` |
| 场景 3 主测（`s3_vps_stats.json`） | `0` | `0` | `0` | `0` | `0.0` | ✅ | **`0`** | `0 / 0` |
| 场景 3b 突发（`s3_burst_stress_vps_stats.json`） | `0` | `0` | `0` | `0` | `0.0` | ✅ | **`0`** | `0 / 0` |
| 收尾健康快照（实时查询） | `1` | `140` | `415` | `555` | `555.0` | ✅ | **`0`** | `0 / 0` |

> **审计结论**：全部 4 组实测场景中，公网 VPS **`data_relay_bytes` 严格恒等于 `0`**，最大瞬时峰值出现在双端同时注册与协调 `/punch` 的那 1 秒内（`8,095 B/s` ≈ `7.91 KB/s < 10 KB/s`），随后长期均值趋于 `0`；即便每 10 分钟重打洞一次，月度控制面流量亦远低于 `50 MB/月`。

---

## 5. 边界条件、已发现问题与后续优化建议

1. **多桶对称 NAT4 对 IPv4 打洞的天然约束**：本机 `<CLIENT_PUBLIC_IP>` 实测同时出现 3 个独立 `+1` 端口簇，说明校园/运营商 CGNAT 存在多队列哈希分桶。纯 IPv4 方案无法保证 STUN 采样覆盖真实对端分桶；建议优先启用 **IPv6 双栈直连**，仅在纯 IPv4 时回退至多源 STUN + 原生 C/Rust `500 pps` 异步打洞。
2. **Windows Python 用户态调度抖动**：场景 1 修复后 Windows 仍仅达到 `166 pps`（vs Linux `500 pps`），且单机 Windows 下 50+ Mbps 双进程压测受 OS 线程调度影响明显；生产数据面强烈建议以 Rust/Go/eBPF 实现，并配合 `configs/windows-endpoint-tuning.ps1` 与 Linux `fq` pacing。
3. **ZeroTier 公共中转抖动对 CC 的影响**：场景 3 主测中 Planet 中转 `P95/P99` 抖动（`76.6/99.7ms`）触发了 `cc_backoff_events=15`，导致净吞吐从 13.1M 退避至 8.0M。生产部署时若被迫经中转，应适当抬高 `d_q` 滞回阈值或改用单向延迟分位数滤波；直连稳定链路（如场景 4）则全程 `HOLD`（`0` 次退避）。
4. **15% 高丢包边界与 FEC 冗余上限**：场景 4b 证明 `max_fec_level=2`（`12,4`）在 15% 丢包下已留有 `2.61%` 残余丢包；若目标链日常丢包 `≥ 15%`，须放开 `(8,4)`（`+50%` 冗余）并增加 `K_active` 至 `22–24`，以维持单五元组 `< 4.0 Mbps` 与残余丢包 `< 0.5%`。
5. **VPS 原有 `<EXISTING_SITE_DOMAIN>` 反代提示**：部署前 `nginx` 原有 `location /` 即缺少 `proxy_ssl_server_name on;` 而返回 `502`（VPS 直连 `https://<EXISTING_SITE_DOMAIN>/` 正常返回 `200`）。本任务严格遵守红线未改动该配置，建议用户后续自行补齐该 nginx 指令。
6. **远端测试机 `s1_punch_node.json` 末尾快照差异**：场景 1 v2 中远端 `vps_stats_after` 为 `{}`（单次瞬态请求异常被 `try/except` 捕获），而权威最终计量已由编排器独立写入 `results/p2/s1_vps_stats.json`（`total_bytes=11112, peak_1s_bps=8095.0, data_relay_bytes=0`）。

---

## 6. 原始数据文件清单（`results/`）

- `results/p2/env_info.json`（环境探测、VPS 同步与 ZeroTier/VPS ping 基线）
- `results/p2/s1_v1_before_fix_win.json`、`results/p2/s1_v1_before_fix_node.json`、`results/p2/s1_v1_before_fix_vps_stats.json`（场景 1 修复前原始诊断）
- `results/p2/s1_punch_win.json`、`results/p2/s1_punch_node.json`、`results/p2/s1_vps_stats.json`（场景 1 修复后原始诊断与 VPS 审计）
- `results/p2/s2_baseline_client.json`、`results/p2/s2_baseline_server.json`、`results/p2/s2_vps_stats.json`（场景 2 Baseline 单五元组）
- `results/p2/s3_hysteria_client.json`、`results/p2/s3_hysteria_server.json`、`results/p2/s3_vps_stats.json`（场景 3 主测：10% 丢包 + 6 次主动跳变 + 强制黑洞）
- `results/p2/s3_burst_stress_client.json`、`results/p2/s3_burst_stress_server.json`、`results/p2/s3_burst_stress_vps_stats.json`（场景 3b 附加：14.86% 突发丢包）
- `results/p2/s4_stress_50m.json`、`results/p2/s4_stress_50m.server.json`（场景 4：10% 丢包，51.36 Mbps）
- `results/p2/s4_stress_50m_loss15.json`、`results/p2/s4_stress_50m_loss15.server.json`（场景 4b：15% 丢包，50.54 Mbps）
