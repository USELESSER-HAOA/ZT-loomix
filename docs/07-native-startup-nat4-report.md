# 07 — HysteriaNet Phase 5 原生 C11 数据面加速、`STARTUP` 过冲抑制与 12-STUN NAT4 取证打洞实测报告

> **诚实性声明**：本报告所有指标均直接源自 `results/p5/*.json`（以及对照基线 `results/p3/*.json`、`results/p4/*.json`、`results/p2/s4_stress_50m.json`），零挑拣、零伪造、零硬编码凭据。对于真实跨网纯 IPv4 NAT4 打洞仍未穿透（`punched=false`）、无 IPv6 环境下 ZeroTier Planet 中转基底仍为 `~47–55 ms`、`p5_t2` 残余丢包为 `6.43%` 等事实，本报告均如实披露原始数据与物理根因。

---

## 1. Phase 5 三大核心改进与构建摘要

- **方向 ① — C11 原生数据面加速与独立 UDP 引擎（`@native-c`，板消息 `#70`）**：
  - `native/hysteria_fec_pacer.c`：GF(256) `0x11d` 列缩放 Cauchy RS（第 0 行纯 XOR 快路径 + 运行时 SSSE3 `pshufb` / 纯 C 回退）、`hn_xor_mask_48`、微秒级 GCRA pacer（Win: QPC + `timeBeginPeriod(1)` + `<=300µs` spin；Linux: `CLOCK_MONOTONIC` + `clock_nanosleep` + `<=250µs` spin）。
  - `native/hysteria_udp_engine.c`：纯 C11 零第三方依赖，`WSAPoll`/`poll`（不受 `FD_SETSIZE` 限制），提供 `punch` 与 `dataplane-bench` 子命令（内置 10×100ms 滑动窗口 `5.0M/80%` 阻断器、微秒级双向延迟队列、内联 GF(256) Cauchy RS）。
  - 远端 `10.0.0.219` 原生编译产物（`gcc 13.3.0 -O3`，`python3 native/build.py`，见 `#75`）：`libhysteria_native.so`（`33,048 B`）与 `hysteria_udp`（`42,744 B`），`native_accel.is_available() == true`（编译附一条非致命 `-Walloc-size-larger-than=` 警告于 `hysteria_fec_pacer.c:373`）。本机 Windows 产物：`hysteria_native.dll`、`hysteria_udp.exe`。
- **方向 ② — 收紧 `STARTUP` 过冲并透明挂接 `native_accel`（`@startup-stun`，板消息 `#72`）**：
  - `src/hysterianet/bandwidth_adapt.py`：默认 `startup_gain` 从 `1.50` 收紧至 **`1.28`**，按 `step_interval = max(0.12, 1.5 * rtt_est_sec)` 节流攀升；维护 `_startup_max_clean_delivery` 硬顶 `min(probe_rate, max(initial_mbps * 1.35, _startup_max_clean_delivery * 1.35))`；增加早期软限速退出（`loss >= 0.25 && offered >= 0.85 * c_est && delivery < 0.80 * offered` 立即退出 `STARTUP → DRAIN`）。
  - `src/hysterianet/fec.py` & `src/hysterianet/pacer.py`：`FecEncoder` / `FecDecoder` 与 `GCRAPacer` 在 `native_accel.is_available()` 时自动透明加速，无库时优雅回退 Python。
- **方向 ③ — 12+ 异源 STUN CGNAT 取证与原生打洞对接（`@startup-stun`，板消息 `#72`）**：
  - `src/hysterianet/nat4_punch.py`：扩展 `DEFAULT_STUN_SERVERS` 至 **12 个异源公网 IPv4 STUN**，并发解析并按不同 IPv4 去重；新增 `classify_cgnat_allocation()` 判定 EIM / APDM、桶数量、桶内步进与轮询分配模式；接入 `hysteria_udp punch`（`192` socket / `1,000 pps`）。
- **单测基线**：`PYTHONPATH=src python -m unittest discover -s tests -v`：**`46/46 OK`（`37.868s`）**（`#72`）。

---

## 2. Phase 3 → Phase 4 → Phase 5 真实跨网 ZeroTier 完整对比

链路：`10.0.0.219`（`mock_sunshine` + `HostBridge`）→ `10.0.0.100`（`ClientBridge` 自动发现 + `moonlight_consumer`），时长 `45s`，`5.0 Mbps / 80%` UDP 阻断 + `10%` 基线丢包 + `t=12s` 强制黑洞 `8s`（Phase 4/5 均从 **`initial=10M, max=1000M` 起步、无 20M 提示、请求 `50.0 Mbps`**）。

| 指标 | Phase 3（`test_c`，请求 15M） | Phase 4（`p4_test1`，请求 50M） | **Phase 5（`p5_t2`，请求 50M）** | Phase 4 → Phase 5 变化 |
| :--- | :---: | :---: | :---: | :--- |
| **`native_accel_active`（双端 C11）** | `False`（纯 Python） | `False`（纯 Python） | **`True`**（`.dll` + `.so`） | 全链路启用 C GF(256) RS + GCRA |
| **`STARTUP` 峰值 `wire_budget_mbps`** | 无自适应 | **`113.906 Mbps`** | **`29.911 Mbps`** | **`-73.7%`（压进 `< 30M` 目标）** ✅ |
| **`STARTUP` 峰值 `offered_mbps`** | — | **`62.336 Mbps`** | **`24.980 Mbps`** | **`-59.9%`** ✅ |
| **`STARTUP` 峰值 `c_est_mbps` / 采样点** | — | `113.906M` / `18` 点 | **`35.170M` / `9` 点** | 攀升更平稳克制 |
| **终态 `c_est` / `wire_budget`** | 锁死 `~30.4M` | `15.752M` / `13.862M` | **`19.537M` / `14.653M`** | 更贴近 ~20M 真实瓶颈 |
| **`mock_sunshine` 终态码率 / 调速次数** | `15.0M` / `0` | `8.251M` / `53` | **`9.812M` / `70`**（范围 `1.19–50.0M`） | 闭环更细腻 |
| **实际发送 `tx_wire_bytes`** | `177,655,959 B` (`~177.66 MB`) | `120,161,028 B` (`~120.16 MB`) | **`82,995,905 B` (`~83.00 MB`)** | **`-30.9%` 无效过发流量** ✅ |
| **FEC 终态 / 门控次数** | `L4 (8,8)` / — | `L3 (8,4)` / `222` | **`L2 (12,4)` / `200`** | 更低冗余开销，稳定不死锁 |
| **单五元组峰值 / `trips`** | `3.9089M` / **`0`** | `3.9130M` / **`0`** | **`3.9073M` / `0`** | 严格低于 `5.0M` 阻断阈值 ✅ |
| **强制黑洞丢包 (`total_dropped_forced`)** | `0`（提前被切走） | `997` 包 | **`483` 包**（`t=12.0002s` 命中） | 精确注入 `8s` 80% 黑洞 |
| **故障切换 (`failover_switches`)** | **`739` 次** | `3` 次（`+7` 主动） | **`1` 次**（`+10` 主动） | **P3→P5 下降 `739×`**（`corr_cong=16, suppressed=3668`） |
| **Consumer 有效视频码率** | `13.2706 Mbps` | `11.4945 Mbps` | **`9.1795 Mbps`**（`active=9.1909M`） | 以稳态质量换取大幅降丢包 |
| **Consumer 完整视频帧率** | `1,427 / 2,539 (56.20%)` | `2,096 / 2,698 (77.69%)` | **`2,384 / 2,697 (88.39%)`** | **`+10.70 pp`（`52.97 fps`）** ✅ |
| **IDR 关键帧完整率** | `9 / 43 (20.93%)` | `30 / 45 (66.67%)` | **`39 / 45 (86.67%)`** | **`+20.00 pp`（vs P3 `4.14×`）** ✅ |
| **Consumer RTP 丢包率 `Err`** | `8.05%` | `21.26%` | **`6.43%`**（`2,996 / 46,579`） | **`-14.83 pp`（仍未达 `<2%`，见 §6）** |
| **Host 探测 RTT `P50 / P95 / P99`** | `58.971 / 136.689 / 201.495 ms` | `48.936 / 133.522 / 188.244 ms` | **`53.644 / 138.505 / 221.693 ms`** | 仍受 Planet 中转抖动主导 |
| **Consumer 帧间隔 `P50 / P95 / P99`** | — | `15.984 / 34.265 / 57.879 ms` | `15.636 / 43.637 / 78.523 ms` | 最大帧间隔 **`3,747 → 844 ms`（`-77.5%`）** ✅ |
| **`client_host_stats_ok` / VPS 中转** | `False` / `0 B` | `True` / `0 B` | **`True` / `0 B`** | 遥测闭环完整，`peak=1680 B/s` |

> **关键发现**：`p5_t2` 中 `STARTUP` 阶段峰值被成功压制在 **`29.911 Mbps`**（Phase 4 为 **`113.906 Mbps`**），彻底消除了启动瞬间的 5.7× 过冲雪崩；随后在 `PROBE_BW`（`t=24.623s`）短暂上探至 `49.455 Mbps`（`offered=36.426M, loss=12.75%`）并干净回落，因此总包损从 `21.26%` 骤降至 **`6.43%`**，完整帧率升至 **`88.39%`**、IDR 升至 **`86.67%`**、最长卡顿从 `3.75s` 压至 `0.84s`。

---

## 3. 方向 ③：12 异源 STUN CGNAT 分桶取证与原生 C `192` Socket `1,000 pps` 打洞实测

### 3.1 12 异源 STUN 并发取证表（`results/p5/p5_t1_cgnat_win.json` & `p5_t1_cgnat_node.json`）

两台主机均成功并发解析出 **`9` 个不同公网 IPv4**，其中 **`8/9` 可达**（仅 `stun.sipgate.net:3478` 双端均超时）：

| 端节点 | 公网 IP | 可达 / 解析 IP | 判定模式 | 桶数 | 连续 8 socket 分配模式 | `stride / IQR` | 耗时 | 最快 STUN | 端口桶分布明细 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **WIN (`10.0.0.100`)** | `<CLIENT_PUBLIC_IP>` | **`8 / 9`** | **`NAT4_MULTI_L`** | **`2`** | **`round_robin_buckets`** | `1 / 0` | `1.140 s` | `stun.chat.bilibili.com:3478` (`16.0 ms`) | **桶 0**：`21441–21474`（`stride=1, IQR=1`, 5 源：`bilibili, cloudflare, freeswitch, google, miwifi`, `same=4/seq=5`）<br>**桶 1**：`56521–56544`（`stride=1, IQR=0`, 4 源：`bilibili, hot-chilli, nextcloud, blackberry`, `same=4/seq=3`） |
| **NODE (`10.0.0.219`)** | `<REMOTE_PUBLIC_IP>` | **`8 / 9`** | **`NAT4_L`** | **`1`** | **`fixed_bucket_linear`** | `1 / 0` | `1.333 s` | `stun.chat.bilibili.com:3478` (`35.08 ms`) | **桶 0**：`19046–19062`（`stride=1, IQR=0`, 全部 8 源均落入同桶, `same=8/seq=8`） |

**逐源映射明细（单本地 socket 并发探测）**：

| STUN 服务器 | WIN 映射端口 / RTT | NODE 映射端口 / RTT |
| :--- | :---: | :---: |
| `stun.chat.bilibili.com:3478` | `56521`（桶 1）/ `16.0 ms` | `19046` / `35.08 ms` |
| `stun.miwifi.com:3478` | `21442`（桶 0）/ `16.0 ms` | `19049` / `37.54 ms` |
| `stun.l.google.com:19302` | `21441`（桶 0）/ `219.0 ms` | `19047` / `58.37 ms` |
| `stun.cloudflare.com:3478` | `21443`（桶 0）/ `188.0 ms` | `19048` / `223.11 ms` |
| `stun.freeswitch.org:3478` | `21444`（桶 0）/ `297.0 ms` | `19054` / `217.84 ms` |
| `stun.hot-chilli.net:3478` | `56523`（桶 1）/ `219.0 ms` | `19052` / `255.57 ms` |
| `stun.nextcloud.com:443` | `56522`（桶 1）/ `766.0 ms` | `19050` / `223.87 ms` |
| `stun.voip.blackberry.com:3478` | `56525`（桶 1）/ `250.0 ms` | `19053` / `255.56 ms` |
| `stun.sipgate.net:3478` | 超时（`ok=false`） | 超时（`ok=false`） |

### 3.2 原生 C `hysteria_udp punch` 同步跨网打洞结果（`results/p5/p5_t1_*.json`）

协调房间 `p5-nat4-1797764874`（token `0a14ada1`），经 VPS `/sync` + `/register` + `/punch` 对齐 `server_start_ms=1797764881126`（`win_offset=-911.17 ms / vps_rtt=57.43 ms`，`node_offset=+29.58 ms / vps_rtt=51.97 ms`）：

| 端节点 | `pool_size` | `targets_count` | 目标端口生成 | `packets_sent` | **`actual_pps`** | `elapsed_sec` | `hits` | **`punched`** | 备注 |
| :--- | :---: | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **WIN → `<REMOTE_PUBLIC_IP>`** | `192` | `80` | NODE 预测簇（`19062..`） | **`15,000`** | **`1000.0`** | `15.0` | `0` | **`False`** | 相比 Phase 2 Python (`166 pps`) **提升 `6.0×`** |
| **NODE → `<CLIENT_PUBLIC_IP>`** | `192` | `82` | WIN 双桶交错（`21474, 56544, 21475, 56545...`） | **`15,000`** | **`1000.0`** | `15.0` | `0` | **`False`** | 精确锁定目标 `1000.0 pps` |

**诚实根因分析**：
1. 原生 C 引擎彻底消除了 Windows Python `166 pps` 瓶颈，双端在 `192` socket 下均精确达成 **`1000.0 pps`**（`15,000` 包 / `15.0s`）。
2. 但打洞仍未命中（`hits=0`）的关键物理原因在于 **WIN `<CLIENT_PUBLIC_IP>` 的多桶/多队列对称 CGNAT**：Phase 2 测得 3 个独立 `+1` 簇（`5885`, `24193`, `57754`），Phase 5 测得 2 个独立 `+1` 簇（`21441`, `56521`），且 8 个不同 STUN 源在同 socket 上即已分散进两个端口池（并呈 `round_robin_buckets`）。**目的 IP `<REMOTE_PUBLIC_IP>` 极可能被 CGNAT 哈希或轮询至与 8 台 STUN 均不重合的第 3 个活跃桶或远超预测窗口（仅 `~80` 端口）的高水位偏移处**。此外，双方同时新开 `192` socket 会进一步将各自 CGNAT 计数器向前推进 `~96–192` 个端口，而双端同时打洞时未在打洞瞬间重测对端新桶偏移。
3. **结论**：在“无 IPv6 + 双端严格有状态 NAT4（其中一端为多桶 CGNAT）”边界下，ZeroTier 经阿里云 Planet 中转仍是当前唯一连通路径；后续如欲纯 IPv4 穿透，需将原生 `targets` 窗口扩展到 `300–500` 端口/簇并改用 **锚定 socket 复用 + 更大生日矩阵（如 256×256 @ 2,000 pps）** 或引入 IPv6 双栈逃生通道。

---

## 4. 方向 ①：纯 C `hysteria_udp dataplane-bench` vs Python 50+ Mbps 压测对比

统一条件：远端 `10.0.0.219` 8 核 loopback，模拟 `30 ms` 物理 RTT（`extra_owd_ms=15.0`）、`5.0 Mbps / 80%` 五元组阻断、`per_tuple_cap=3.95 Mbps`、`K_active=20, S_warm=3`、`RS(12,4)`。

| 实现与场景 | 目标码率 | 净 Goodput (Mbps) | 线速 (Mbps) | 单五元组峰值 / `trips` | FEC 前→后丢包率 | RTT **`P50 / P95 / P99`** (ms) | `RTT P50 / 物理` | FEC 编/解码吞吐 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Phase 2 Python**（`s4_stress_50m`, `10%` loss, `20s`） | `52.0` | `51.3614` | `63.4791` | `3.9633` / `0` | `10.16% → 0.61%` | `33.156 / 36.951 / 49.354` | `110.91%` | `~1.81 / 2.35 Gbps` |
| **Phase 4 Python 桥接**（`p4_test2_loopback`, `5%` loss, `25s`） | `70.0` 请求 | `23.4439` | `~30.28` 预算 | `3.9076` / `0` | `7.54%` (RTP) | `32.585 / 121.085 / 240.097` | `108.62%` | `~1.81 / 2.35 Gbps` |
| **Phase 5 纯 C11**（`p5_t3_native_50m_loss5`, `5%` loss, `15s`） | **`55.0`** | **`54.989`** ✅ | `74.800` | **`3.741` / `0`** ✅ | **`4.966% → 0.023%`** ✅ | **`30.041 / 30.061 / 30.074`** ✅ | **`100.14%`** ✅ | **`22.55 / 65.23 Gbps`** |
| **Phase 5 纯 C11**（`p5_t3_native_50m_loss10`, `10%` loss, `15s`） | **`55.0`** | **`54.682`** ✅ | `74.800` | **`3.741` / `0`** ✅ | **`9.990% → 0.582%`** ✅ | **`30.041 / 30.060 / 30.072`** ✅ | **`100.14%`** ✅ | **`23.02 / 47.70 Gbps`** |

> **关键数字对比（纯 C11 相对 Python）**：
> - `packets_sent = 85,940`（`loss5`：`rx=81,672 + recovered=4,248`；`loss10`：`rx=77,355 + recovered=8,085`）；
> - 额外延迟开销从 Python 端到端桥接的 `P95=121.085 / P99=240.097 ms`（与引擎的 `33.156 / 36.951 / 49.354 ms`）直接碾压至 **`P50=30.041 / P95=30.060 / P99=30.072 ms`**（**相对 30.0 ms 物理 RTT 仅 `+0.04~0.07 ms`，即 `100.14%` 远优于 `≤ 125%` 要求！**）；
> - Linux `gcc 13.3.0 -O3` 下 GF(256) Cauchy RS 编码达 **`22.55–23.02 Gbps`**、解码达 **`47.70–65.23 Gbps`**；单五元组峰值严格稳定在 **`3.741 Mbps < 5.0 Mbps`**、**`trips = 0`**！

---

## 5. 公网 VPS 零数据中转审计

来源：`http://<VPS_PUBLIC_IP>/hysteria-sig/stats`（硬上限 `limit_bps = 8192 B/s`、`burst_bytes = 10240 B`、`max_body_bytes = 2048 B`）：

| 审计阶段（文件） | 请求数 | `rx_bytes` | `tx_bytes` | `total_bytes` | `peak_1s_bps` | `< 10 KB/s` | `data_relay_bytes` | `413 / 429` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`p5_t1`（12-STUN + 同步打洞）**（`p5_t1_vps_stats.json`） | `10` | `3,009` | `5,900` | `8,909` | **`7,782.0`** | ✅ | **`0`** | `0 / 0` |
| **`p5_t2`（ZT 50M→20M 串流）**（`p5_t2_vps_stats.json`） | `4` | `1,861` | `2,708` | `4,569` | **`1,680.0`** | ✅ | **`0`** | `0 / 0` |
| **`p5_t4`（收尾终态审计）**（`p5_t4_hygiene.json`） | `5` | `2,001` | `3,136` | `5,137` | **`1,680.0`** | ✅ | **`0`** | `0 / 0` |

> 全程 **`data_relay_bytes` 严格恒等于 `0`**，最高瞬时峰值 `7,782.0 B/s`（`7.60 KB/s < 10 KB/s`），`rejected_413 = 0, rejected_429 = 0`。

---

## 6. 诚实边界评估与卫生审计

### 6.1 仍未彻底解决的物理边界
1. **无 IPv6 下的延迟基底**：当前 `10.0.0.100 ↔ 10.0.0.219` 走阿里云 Planet 中转，空载物理 RTT 本身 `47–55 ms`；在 `p5_t2` 中 `rtt_p50 = 53.644 ms`（`P95=138.505 ms`）。只有摆脱 Planet 中转（IPv6 直连或穿透多桶 CGNAT）才能把真实跨网 RTT 压到 `< 50 ms`。
2. **`p5_t2` 的 `rtp_loss = 6.43%`**：已较 Phase 4（`21.26%`）大幅下降 `14.83 pp`，但叠加了 `t=12.0s` 注入的 `483` 个强制黑洞丢包、`10%` 基线丢包以及 `t=24.623s` `PROBE_BW` 短暂上探至 `49.455M`（`loss=12.75%`），加上 Planet 自身波动，尚未稳压到 `< 2%`。而在无中转干扰的纯 C `p5_t3` 中，**`loss=5% → 0.023%`、`loss=10% → 0.582%`** 已稳远低于 `2%`。
3. **生产化下一步**：将 `sunshine_bridge.py` 的热路径发/收包循环与 `RS/GCRA` 进一步整体下沉进 `hysteria_udp`（消除 Python 进程间 UDP 与 GIL 调度），并针对 `NAT4_MULTI_L` 增加更宽的目标窗口/锚定端口复用。

### 6.2 卫生与安全审计（`results/p5/p5_t4_hygiene.json`）

| 审计项 | 实测结果 | 状态 |
| :--- | :--- | :---: |
| 真实 Sunshine 实时状态 | `200 SUNSHINE_SERVER_FREE`（`currentgame=0`, `Sunshine v2026.608.173618.杂鱼`） | ✅ |
| 本机清理（`local_cleanup`） | `LOCAL_CLEANUP_DONE` | ✅ |
| 远端 `10.0.0.219` 清理与进程快照 | `remote_ps` 仅剩 `zerotier-one`（PID `450519`）与 `hysteria client`（PID `3519558`），无任何 `hysterianet` / `hysteria_udp` 残留；*注：`remote_cleanup` 字段为空字符串系 `cleanup_remote()` 的 `pkill -f` 匹配自身 `bash -c` 命令行提前退出所致，未伪造 `CLEANUP_DONE`* | ✅（附注） |
| 远端 `zerotier-cli` | 普通用户 `haoa` 无 `authtoken.secret` 读权限（预期行为，未提权） | ℹ️ |
| VPS 零数据中转审计 | `data_relay_bytes = 0`, `peak_1s_bps = 1680.0 < 10 KB/s` | ✅ |

---

## 7. 原始数据文件清单（`results/p5/`）

- `p5_t1_cgnat_win.json`、`p5_t1_cgnat_node.json`、`p5_t1_coord.json`、`p5_t1_punch_win.json`、`p5_t1_punch_node.json`、`p5_t1_vps_stats.json`
- `p5_t2_summary.json`、`p5_t2_consumer.json`、`p5_t2_host_bridge.json`、`p5_t2_client_bridge.json`、`p5_t2_mock_sunshine.json`、`p5_t2_vps_stats.json`
- `p5_t3_native_50m_loss5.json`、`p5_t3_native_50m_loss10.json`
- `p5_t4_hygiene.json`
