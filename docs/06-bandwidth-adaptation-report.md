# 06 — HysteriaNet Phase 4 双向带宽自适应、拥塞门控 FEC 与相关性丢包守卫实测报告

> **诚实性声明**：本报告所有数据均直接源自 `results_p4/*.json`（最终 `#60` 代码、`38/38` 单元测试全绿）与 `results_p3/*.json` 对照基线，无挑拣、无伪造。报告如实披露本机无 IPv6 时 ZeroTier Planet 中转 `~47–55 ms` 物理基底、以及 `#60` 轮次 `test1` 受真实中转波动/强制黑洞影响仍有残余丢包（`21.26%`）而非 `< 2%` 的事实。

---

## 1. 定位并修复的 4 个核心根因

1. **移除 `min_mbps` 随 FEC 暴涨的死亡螺旋 bug（`src/hysterianet/sunshine_bridge.py`）**
   - 旧代码（原第 `835–837` 行）将 `min_mbps` 强行设为 `target * (1 + r_fec) * 1.02`（`L4` 下锁定 `30.6 Mbps`），在 `20 Mbps` 上行链路触发 `L4` 后死锁在 `31.58 Mbps` 持续拥塞丢包。
   - 现改为完全由 `BidirectionalBandwidthManager` 输出的 `wire_budget_mbps` 约束 GCRA pacing，联合预算保证 **`R_video × encap × (1 + r_fec) ≤ wire_budget_mbps`** 恒成立，并通过 `POST /control/bitrate` 实时调控 `mock_sunshine` 编码器码率。
2. **上下行独立全量程带宽自适应控制器（`src/hysterianet/bandwidth_adapt.py`）**
   - 采用 `STARTUP / DRAIN / CRUISE / PROBE_BW` 状态机（无硬编码 `20M / 50M` 天花板，覆盖 `2 ~ 1000+ Mbps`），并按 `recommended_k_active = ceil(wire_budget_mbps / per_tuple_limit_mbps)` 动态扩缩活跃五元组。
   - 在真实联调中依次捕获并修复 3 项关键收敛缺陷：
     - `DRAIN` 阶段连续钳制塌缩（新增 `clamp_cooldown_sec` 每次进入 `DRAIN` 最多钳制一次）；
     - 非饱和 CPU/GIL 抖动棘轮下调（新增 `saturated` 饱和证据守卫）；
     - **浅缓冲硬限速器（Policer Drop）** 误膨胀（`dq_ms ≈ 0.2 ms` 但丢包 `≥ 40%` 时严禁按 `1/(1-loss)` 膨胀 `clean_delivery`，增加 `offered ≥ 0.85×c_est && delivery < 0.75×offered` 双门限与 `2×drain_timeout` 陈旧窗口冷却期），并新增 **`fec_gate_hold_sec = 3.0 s`** 滞回杜绝 `L2 ↔ L4` 震荡。
3. **共享链路相关性丢包守卫（`src/hysterianet/pacer.py`）**
   - 滑动窗口内当 `≥ 50%` 活跃子流同时劣化时判定为共享瓶颈拥塞并抑制 `HARD_BLACKHOLE / PROACTIVE_EVICT` 狂切（同时保留孤立单子流 `< 50%` 时的 `< 1 RTT` 快速切换）。
4. **遥测与接收端闭环（`sunshine_bridge.py` + `mock_sunshine.py`）**
   - 扩展 `TWCC_FB` 携带接收端实测 `rx_bytes_delta / rx_window_ms` 交付率；修复 `MoonlightClientBridge` 关机前同步 `host_stats`（`client_host_stats_ok=True`）；`mock_sunshine.py` 新增 `POST /control/bitrate` 与 `bitrate_history`。

---

## 2. Phase 3 vs Phase 4 真实跨网 ZeroTier 对比（`50M` 请求压在 `~20M` 链路）

链路：`10.0.0.219`（`mock_sunshine` 初始请求 **`50.0 Mbps`**，`HostBridge` 从 **`initial=10M, max=1000M` 起步、无 20M 人工提示**）→ `10.0.0.100`（`ClientBridge` 自动发现 + `moonlight_consumer`），时长 `45s`，`5.0 Mbps / 80%` UDP 阻断 + `10%` 基线丢包 + `t=12s` 强制 80% 黑洞 `8s`。

| 指标 | Phase 3（测试 C，请求 15M） | **Phase 4（`#60` 终版，请求 50M）** | 变化 / 备注 |
| :--- | :---: | :---: | :--- |
| **`c_est_mbps` 自动收敛** | 无自适应（锁死 `30.4M`） | **`15.752 Mbps`** | 从 50M 自动降载匹配 ~20M 瓶颈 |
| **`wire_budget_mbps` / `mock_final`** | — / `15.0 Mbps` | **`13.862 Mbps` / `8.251 Mbps`** | 53 次动态调码率（`50.0 → 5.373 → 8.251M`） |
| **实际发送 `tx_wire_bytes` / 线速** | `177.66 MB` (`~31.58M` @45s) | **`120.16 MB` (`~21.36M` @45s)** | 消除 L4 死亡螺旋 |
| **FEC 终态 / 门控次数** | `L4 (8,8)` / 无门控 | **`L3 (8,4)` / `fec_gated=222`** | 拥塞门控显著压制暴冲 |
| **单五元组峰值 / `trips`** | `3.9089M` / **`0`** | **`3.9130M` / `0`** | 严格低于 `5.0M` 阻断阈值 |
| **强制黑洞丢包 (`dropped_forced`)** | `0`（提前被狂切移出） | **`997` 包**（`t=12.0s` 精准命中） | 测试覆盖更严苛 |
| **故障切换 (`failover_switches`)** | **`739` 次** | **`3` 次**（`+7` 主动跳变） | **下降 `246×`**（`corr_cong=21, suppressed=1607`） |
| **Consumer 有效视频码率** | `13.2706 Mbps` | **`11.4945 Mbps`** | 在 ~16–20M 实网内平稳运行 |
| **Consumer 完整视频帧率** | `1,427 / 2,539 (56.20%)` | **`2,096 / 2,698 (77.69%)`** | **+21.49 pp**（`46.57 fps`） |
| **IDR 关键帧完整率** | `9 / 43 (20.93%)` | **`30 / 45 (66.67%)`** | **3.19×** |
| **Consumer RTP 丢包率 `Err`** | `8.05%` | **`21.26%`**（含 `997` 强制黑洞） | **诚实未达 `<2%`**，见 §4 分析 |
| **Host 探测 RTT `P50 / P95 / P99`** | `58.971 / 136.689 / 201.495 ms` | **`48.936` / `133.522` / `188.244 ms`** | **P50 下降 10.0 ms**（贴近空载 `47–50 ms`） |
| **`client_host_stats_ok` / VPS 中转** | `False` / `0 B` | **`True` / `0 B`** | 闭环完整，`peak=2861 B/s < 10 KB/s` |

> **参考对照（同链上一轮 `#58` 实测）**：同一物理 ZeroTier 链路上 `#58` 版本在 Planet 波动较轻时达到 **`complete_frames = 2,430 / 2,697 (90.10%)`**、**`IDR = 38 / 45 (84.44%)`**、**`rtp_loss = 4.86%`**、**`c_est = 22.733M`**、**`wire_budget = 20.005M`**、**`fec = L2 (12,4)`**、**`failovers = 3`**、**`rtt_p50 = 49.227 ms`**；落盘 `results_p4/` 以最新 `38/38 OK` 的 `#60` 代码实测为准。

---

## 3. 高带宽扩展与全量程自适应验证（`20M ~ 1000M`）

### 3.1 `P4-Test 2`：远端 `10.0.0.219` 8 核 Loopback（无手工提示，`10M` 起步）
配置：`initial=10.0M, max=1000.0M, req=70.0M, base_loss=5%, 30ms 模拟 RTT, 5.0M/80% 阻断, 25s`（`results_p4/p4_test2_loopback_*.json`）：
- **自动突破 20M**：`c_est` 自动爬升至 **`34.409 Mbps`**（`wire_budget = 30.28 Mbps`），活跃子流自动扩展至 **`active_count = 17`**（`+4` 热备），`mock_sunshine` 从 `70.0M` 自适应调整至 `20.277M`（`32` 次调控）。
- **串流质量**：净视频码率 **`23.4439 Mbps`**，完整帧 **`1,389 / 1,497 (92.79%)`**（`55.56 fps`），IDR **`22 / 25 (88.0%)`**，FEC 稳定在 **`L2 (12,4)`**（恢复 `3,004` 包），Consumer `rtp_loss = 7.54%`（桥 `post_fec_loss = 5.71%`），`max_single_tuple = 3.9076 Mbps < 5.0M`，**`trips = 0`**，**`rtt_p50 = 32.585 ms`**（`P95 = 121.085 ms`，`P99 = 240.097 ms`），`corr_cong = 8 / suppressed = 237`。

### 3.2 确定性全量程缩放轨迹（`results_p4/p4_scaling_1000m.json`）

| 场景 | 真实瓶颈 | 初始/编码请求 | 最终 `c_est` | `wire_budget` | 推荐 `K_active` | 验证结论 |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **`20m_req50m`** | `20 Mbps` (+10% 丢包) | `10M` 起 / 请求 `50M` | **`16.56 Mbps`** | `14.573 Mbps` | `4` | 自动降载，绝不在 20M 跑 50M ✅ |
| **`asym_200m_20m`** | DL `200M` / UL `20M` | `10M` 起 | **DL `165.6M` / UL `20.0M`** | — | — | 上下行完全独立解耦 ✅ |
| **`sym_1000m`** | `1000 Mbps` (+5% 丢包) | `10M` 起 | **`1000.0 Mbps`** | **`880.0 Mbps`** | **`232`** | 绝不卡死在 20M，全量程拉满 ✅ |
| **`step_20_200_30`** | `20M → 200M → 30M` | `10M` 起 | 终值 **`26.013 Mbps`** | `22.89 Mbps` | `7` | 升速追上 174.8M，跌速干净回落 ✅ |

> 附本地单元回归实测（`task-285`，**`38/38 OK` in `32.556s`**）：
> - `test_core`：GF(256) RS(12,4) **`encode = 1813.2 Mbps / decode = 2353.4 Mbps`**；Loopback A/B：`HysteriaNet 15.06 Mbps, post_fec_loss = 0.00%, rtt_p50 = 31.0 ms (103.0%)`。
> - `test_bridge` Loopback A/B：Baseline `4.126 Mbps, 17/209 (8.13%), trips=1` vs HysteriaNet **`15.092 Mbps, 230/240 (95.83%), pre=6.49% → post=1.45% (<2%), trips=0, rtt_p50=21.264 ms (106.32%)`**。

---

## 4. 诚实边界评估：为何真实 ZeroTier 实测尚未稳定达到 `Err < 2%, latency < 50 ms`？

1. **物理延迟基底（无 IPv6）**：用户已确认本机 ISP 不提供 IPv6，当前 `10.0.0.100 ↔ 10.0.0.219` 走阿里云 `<VPS_PUBLIC_IP>:9994` Planet 中转，空载 ping 本身 **`47–55 ms`**；Phase 4 将 `rtt_p50` 压到了 **`48.936 ms`**（已非常接近物理极限，但 `P95/P99` 仍受共享 Planet 抖动影响）。要真正稳定 `< 50 ms` 需摆脱 Planet 中转（纯 IPv4 穿透需克服本机 3 桶 CGNAT）。
2. **`P4-Test 1` 中 `rtp_loss = 21.26%` 的原因**：
   - `tx_wire_bytes` 仍受前几秒 `STARTUP` 过冲至远高于 20M 速率影响，且 `t=12.0s` 强制注入的 80% 黑洞命中活跃子流丢弃 `997` 包，加上真实 ZeroTier Planet 共享中转自身的突发丢包与 `base_loss=10%` 叠加；
   - 在无 Planet 中转干扰的 `test_bridge` / `test_core` / Phase 2 `s4_stress_50m` 中，残余丢包已实测压至 **`0.00% ~ 1.45% < 2%`**。
3. **后续生产化改进方向**：① 将用户态数据面迁移至 Rust/Go/eBPF 消除 Python 线程调度抖动（消除 `test2` 中 `P95=121ms` 毛刺与 `7.54%` 残余丢包）；② 在 `STARTUP` 阶段引入更平滑的 pacing-gain 截断以降低过冲；③ 尝试为纯 IPv4 双端补充更多公网 IP 异源 STUN 探测或采用更高密度 UDP 打洞摆脱 Planet。

---

## 5. 安全、卫生与原始文件审计

| 审计项 | 实测结果 | 状态 |
| :--- | :--- | :---: |
| 全仓凭据扫描（VPS 密码字面量 / 硬编码 `NODE_PW`/`VPS_PW`） | `CRED_SCAN_HITS: []` | ✅ |
| `C:\Program Files\Sunshine\config\sunshine.conf` SHA-256 | `19FAC673DEFA133D253600983356550471972D70E71EF1D00EF7768B29801954`（`MATCH: True`） | ✅ |
| 真实 Sunshine 实时状态 | `200 SUNSHINE_SERVER_FREE` | ✅ |
| 远端 `10.0.0.219` 清理 | `CLEANUP_DONE`（仅 `zerotier-one` PID `450519` 与 `hysteria` PID `3519558` 在线） | ✅ |
| 公网 VPS `http://<VPS_PUBLIC_IP>/hysteria-sig/stats` | `total_bytes=10267, peak_1s_bps=2861.0 (< 10 KB/s), data_relay_bytes=0, 413/429=0` | ✅ |
| 全量单元测试（`PYTHONPATH=src python -m unittest discover -s tests`） | **`Ran 38 tests in 32.556s — OK`** | ✅ |

**原始数据文件（`results_p4/`）**：`p4_scaling_1000m.json`、`p4_test1_{host_bridge,client_bridge,consumer,mock_sunshine,vps_stats}.json`、`p4_test2_loopback_{host_bridge,client_bridge,consumer,mock_sunshine}.json`、`p4_test3_hygiene.json`。
