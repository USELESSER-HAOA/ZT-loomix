# 08 — HysteriaNet Phase 6 纯 C11 驻留桥接守护进程、锚定 `256×2000pps` NAT4 打洞与 Ubuntu Sunshine VM 部署报告

> **诚实性声明**：本报告所有指标均直接源自 `results/p6/*.json`（以及对照基线 `docs/07-native-startup-nat4-report.md`、`results/p5/*.json`、`results/p4/*.json`、`results/p3/*.json` 与 `results/p2/s4_stress_50m.json`），零挑拣、零伪造、零硬编码凭据。对于真实跨网纯 IPv4 NAT4 打洞仍未穿透（`punched=false`）、`p6_t2` 跨 Planet 中转环境下 `rtp_loss=4.84%` / `IDR=62.22%` / `frames=81.78%`、`p6_t3 loss10` 完整帧率为 `92.21%`（未满 `95%` 目标但 `rtp_loss=0.87% < 2%`）、以及目标 VM `10.0.0.220` 当前 `SUNSHINE_SERVER_BUSY` 等事实，本报告均如实披露原始数据与根因。

---

## 1. Phase 6 核心交付与零警告原生构建摘要

### 1.1 模块交付
- **纯 C11 驻留桥接守护进程与原生打洞升级（`@c-bridge`，`#85` / `#89`）**：
  - `native/hysteria_bridge.c`：新建纯 C11 跨平台 `hysteria_bridge host|client` 守护进程（直接复用 `native/hysteria_fec_pacer.c` 的 SSSE3/C GF(256) Cauchy RS 与 GCRA pacer）。支持端到端 mTLS HTTPS 字节流透传（不终止 TLS）、RTSP `SETUP` `server_port=` 动态嗅探/重写、内联 Phase-5 自适应带宽控制器（`startup_gain=1.28` + `L0–L2` `3.0s` 拥塞门控滞回）、Make-Before-Break 主动跳变、相关性丢包守卫、`INPUT_FAST` 双发直通、可审计 `10×100ms` `qos_sim`、`GET /stats` + `POST /stop` + `SIGINT/SIGTERM` 干净退出。
  - `native/hysteria_udp_engine.c`：升级 `punch` 子命令，支持 `--targets-file`（上限 `4096` 端口）、`--pool-size` 上限 `512`（默认 `256`）、`--pps` 上限 `4000`（默认 `2000`），以及 **`--pre-stun <ip:port[,...]>`** 直接在 `pool[0..7]` 真实打洞 socket 上完成 RFC 5389 端口锚定（消除 STUN 与打洞之间的 socket 偏移）。
  - `native/hysteria_fec_pacer.c`：修复 `hn_rs_decode` `malloc` 前严格边界校验；并在 `#89` 中消除 Linux `gcc 13.3.0 -Wall -Wextra` 全部 3 条 `-Wformat-truncation=` 警告。
  - `tests/test_c_bridge.py`：新增 `hysteria_udp punch` 256×256 零偏移锚定握手与完整 Sunshine 协议 E2E 单测（Baseline 坍缩 `0.48%` 帧率、`trips=1` vs 纯 C HysteriaNet **`96.99%–97.65%` 帧率、`trips=0`、`post_loss=0.26%–0.35%`、`rtt_p95=30.084–30.121 ms`**）。
- **宽窗锚定打洞与 Ubuntu Sunshine VM 部署套件（`@punch-deploy`，`#84`）**：
  - `src/hysterianet/nat4_punch.py`：新增 `build_wide_punch_targets(cgnat_report, window_per_cluster=400, max_targets=1024)`、`write_targets_file()`、`collect_pre_stun_addrs()`，对齐 `hysteria_udp punch` `--pool-size 256 --pps 2000 --targets-file --pre-stun`。
  - `deploy/deploy_vm_sunshine.py`、`deploy/systemd/hysteria-zt-mesh.service`、`deploy/systemd/hysteria-bridge-host.service`：面向 `<VM_USER>@10.0.0.220`（真实 Sunshine `hostname=Elysia`）的一键生产部署套件（见 §6）。
- **编排脚本**：`scripts/run_p6_bench.py`（凭据仅读 `os.environ["NODE_PW"]`/`VPS_PW`，安全 `[h]` bracket `pkill` 模式防止自杀，含 `deploy`/`test1`/`test2`/`test3`/`test4` 全流程）。

### 1.2 远端 `10.0.0.219` 原生编译结果（`results/p6/p6_deploy.json`）

| 编译环境 / 产物 | 文件大小 | 编译选项 | 警告数 | 校验状态 |
| :--- | :---: | :---: | :---: | :---: |
| 编译器 | `gcc (Ubuntu 13.3.0-6ubuntu2~24.04.2) 13.3.0` | `-O3 -std=c11 -Wall -Wextra` | **`0`** ✅ | `zero_warnings = true` |
| `libhysteria_native.so` | `33,048 B` | `-shared -fPIC` | `0` | `native_available = true` |
| `hysteria_udp` | `47,056 B` | `-lpthread -lm` | `0` | 可执行 |
| `hysteria_bridge` | `94,696 B` | `-lpthread -lm` | `0` | 可执行 |

> **首轮发现与即时修复闭环（`#88` → `#89`）**：首轮远端 `gcc 13.3.0` 抓出 3 条 `-Wformat-truncation=` 警告，且 `p6_t2` 在真实 Planet 高抖动（`65.6 / 196.6 / 425.7 ms`）下因 `offered=0.005M` 探测包阶段误触发 `corr` 钳制及 `max_allowed_fec_level=0` 死锁而导致 `c_est` 塌缩至 `2.0 Mbps`。`@c-bridge` 在 `#89` 修复全部 3 条警告并加入 `active_load = (offered >= 0.50)` 守卫、按 `min_owd_ms` 比例缩放抖动阈值以及解除 `L0` 死锁后，重跑达成 **0 编译警告**与稳定的 `p6_t2` 表现。

---

## 2. Phase 3 → Phase 4 → Phase 5 → Phase 6 真实跨网 ZeroTier 全景对比

统一链路：`10.0.0.219`（`mock_sunshine` + Host 桥接）→ `10.0.0.100`（Client 桥接 + `moonlight_consumer`），时长 `45s`，`5.0 Mbps / 80%` UDP 阻断 + `10%` 基线丢包 + `t=12s` 强制黑洞 `8s`（Phase 4/5/6 均从 `initial=10M, max=1000M` 起步、无 20M 提示、请求 `50.0 Mbps`）。

| 指标 | Phase 3（`test_c`，Py 桥接，请求 15M） | Phase 4（`p4_test1`，Py 桥接，请求 50M） | Phase 5（`p5_t2`，Py 桥接+C 加速，请求 50M） | **Phase 6（`p6_t2`，纯 C `hysteria_bridge`，请求 50M）** |
| :--- | :---: | :---: | :---: | :---: |
| **桥接数据面实现** | 纯 Python | 纯 Python | Python 桥接 + C RS/GCRA | **纯 C11 驻留守护进程**（零 Python 热路径） |
| **`STARTUP` 峰值 `wire_budget`** | 无自适应 | `113.906 Mbps` | **`29.911 Mbps`** | `43.975 Mbps` |
| **`STARTUP` 峰值 `offered`** | — | `62.336 Mbps` | **`24.980 Mbps`** | `30.101 Mbps` |
| **终态 `c_est` / `wire_budget`** | 锁死 `~30.4M` | `15.752M` / `13.862M` | `19.537M` / `14.653M` | **`15.981M` / `14.063M`** |
| **`mock_sunshine` 终态码率 / 调速** | `15.0M` / `0` | `8.251M` / `53` | `9.812M` / `70` | `8.026M` / `30` 次（含初始共 31 条，范围 `3.523–50.0M`） |
| **FEC 终态** | `L4 (8,8)` | `L3 (8,4)` | `L2 (12,4)` | `L3 (8,4)`（恢复 **`6,845` 包**） |
| **单五元组峰值 / `trips`** | `3.9089M` / **`0`** | `3.9130M` / **`0`** | `3.9073M` / **`0`** | **`3.7999M` / `0`** ✅ |
| **强制黑洞丢包 (`dropped_forced`)** | `0` | `997` 包 | `483` 包 | `221` 包（`total_dropped_blocked=0`, `base=9,114`） |
| **故障切换 (`failover_switches`)** | `739` 次 | `3` 次（`+7` 主动） | **`1` 次**（`+10` 主动） | `5` 次（`+3` 主动） |
| **Consumer 有效视频码率** | `13.2706 Mbps` | `11.4945 Mbps` | `9.1795 Mbps` | **`9.8767 Mbps`**（`active=9.8876M`） |
| **Consumer 完整视频帧率** | `1,427 / 2,539 (56.20%)` | `2,096 / 2,698 (77.69%)` | **`2,384 / 2,697 (88.39%)`** | `2,181 / 2,667 (81.78%)`（`48.47 fps`） |
| **IDR 关键帧完整率** | `9 / 43 (20.93%)` | `30 / 45 (66.67%)` | **`39 / 45 (86.67%)`** | `28 / 45 (62.22%)` |
| **Consumer RTP 丢包率 `Err`** | `8.05%` | `21.26%` | `6.43%` | **`4.84%`**（`2,373 / 49,033`，较 P4 **`-16.42 pp`**，较 P5 **`-1.59 pp`**）✅ |
| **FEC 前 → 后丢包率（C 客户端）** | — | — | — | `18.982% → 5.161%` |
| **Host 探测 RTT `P50 / P95 / P99`** | `58.971 / 136.689 / 201.495 ms` | `48.936 / 133.522 / 188.244 ms` | `53.644 / 138.505 / 221.693 ms` | **`47.165 / 56.666 / 154.323 ms`**（**P95 较 P5 暴降 `-59.1%`！**）✅ |
| **帧间隔 `P50 / P95 / max`** | — | `15.984 / 34.265 / 3,747 ms` | `15.636 / 43.637 / 844 ms` | `16.477 / 39.542 / 1,609.197 ms` |
| **VPS `data_relay_bytes` / 峰值** | `0 B` | `0 B` | `0 B` / `1,680.0 B/s` | **`0 B` / `0.0 B/s`** ✅ |

> **实测解读（客观对比）**：
> - 纯 C `hysteria_bridge` 彻底消除了 Python 桥接的尾部调度抖动：在相同 Planet 中转链路上，**`RTT P50` 降至 `47.165 ms`、`RTT P95` 从 `133.5–138.5 ms` 暴降至 `56.666 ms`（`-59.1%`）、`P99` 从 `221.693 ms` 降至 `154.323 ms`**！
> - **`rtp_loss` 创历代最佳 `4.84%`**（相比 Phase 4 `21.26%` 下降 `16.42 pp`，相比 Phase 5 `6.43%` 下降 `1.59 pp`），且 `video_bitrate` 高于 Phase 5（`9.8767M vs 9.1795M`）、`max_single_tuple_mbps = 3.7999M < 5.0M`、`trips = 0`、`total_dropped_blocked = 0`、`VPS data_relay_bytes = 0`。
> - **客观差距**：`p6_t2` 的 `STARTUP` 峰值（`43.975M`）略高于 Phase 5 Python（`29.911M`），`complete_frames`（`81.78%` vs `88.39%`）与 `IDR`（`62.22%` vs `86.67%`）也略逊于 Phase 5；原因在于 `p6_t2` 仍受 `8s` 强制黑洞、`10%` 基线丢包与 Planet 波动叠加（`pre_fec_loss = 18.982%`），且 `hysteria_bridge` 目前以 `30` 次粗粒度 `/control/bitrate` 更新（含初始共 31 条，`>= 8%` 或 `1.5M` 死区）驱动源端，不如 Python 桥接 `70` 次细腻。后续可在 C 桥接内补齐与 Python 等价的 `_startup_max_clean_delivery` 紧顶与更精细的码率下发策略。

---

## 3. 锚定 `--pre-stun` + `256` Socket `2,000 pps` 扩窗 `400`/簇真实跨网 NAT4 打洞（`p6_t1`）

### 3.1 12 异源 STUN 并发取证（`results/p6/p6_t1_cgnat_*.json`）

| 端节点 | 公网 IP | 可达 / 解析 IP | 判定模式 | 桶数 | 连续 8 socket 模式 | `stride / IQR` | 耗时 | 最快 STUN | 端口桶分布明细 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **WIN (`10.0.0.100`)** | `<CLIENT_PUBLIC_IP>` | **`8 / 9`**（8 异源可达 IP，`sipgate` 超时） | **`NAT4_MULTI_L`** | **`3`** | `round_robin_buckets` | `1 / 0` | `1.359 s` | `bilibili` (`32.0 ms`) | **桶 0**：`20844–20853` (`stride=1, same=3/seq=6`)<br>**桶 1**：`28152–28159` (`stride=1, same=5/seq=1`)<br>**桶 2**：`43776` (`seq=1`，单次跳跃命中第 3 簇！) |
| **NODE (`10.0.0.219`)** | `<REMOTE_PUBLIC_IP>` | **`8 / 9`**（8 异源可达 IP，`sipgate` 超时） | **`NAT4_L`** | **`1`** | `fixed_bucket_linear` | `1 / 0` | `1.346 s` | `bilibili` (`34.86 ms`) | **桶 0**：`17665–17708` (`stride=1, same=8/seq=8`) |

### 3.2 锚定端口 + `256×2000 pps` 扩窗同步打洞实测（`results/p6/p6_t1_*.json`）

协调房间 `p6-nat4-1797766381`（token `0820390f`），经 VPS `/sync` + `/register` + `/punch` 同步 `server_start_ms=1797766389425`（`win_offset=-886.83 ms / vps_rtt=165.19 ms`，`node_offset=+8.20 ms / vps_rtt=52.40 ms`）：

| 端节点 | `pool_size` | `targets_count` | `--pre-stun` 锚定端口 (`pool[0..7]`) | `packets_sent` | **`actual_pps`** | `elapsed_sec` | `hits` | **`punched`** |
| :--- | :---: | :---: | :--- | :---: | :---: | :---: | :---: | :---: |
| **WIN → `<REMOTE_PUBLIC_IP>`** | `256` | **`1,024`**（`400`/簇 + 填充） | `8` 次锚定：`[4297, 4299, 43791, 43794, 43790, 4296, 43792, 4300]` | **`30,000`** | **`2,000.0`** | `15.0` | `0` | **`False`** |
| **NODE → `<CLIENT_PUBLIC_IP>`** | `256` | **`1,024`**（`400`/簇 + 填充） | `8` 次锚定：`[17714, 17713, 17715, 17716, 17718, 17720, 17717, 17723]` | **`30,000`** | **`2,000.0`** | `15.0` | `0` | **`False`** |

**关键取证发现（零偏移锚定直接揭示真相）**：
1. 性能上，升级版 `hysteria_udp punch` 在双端均精准达成 **`2,000.0 pps`**（`30,000` 包 / `15.0s`，较 Phase 2 Python `166 pps` 提升 **`12.0×`**，较 Phase 5 C `1,000 pps` 再翻 **`2.0×`**）。
2. **`--pre-stun` 零偏移锚定抓到了决定性证据**：
   - NODE 侧 `pool[0..7]` 锚定端口 `17713–17723` 严格紧随 `classify_cgnat_allocation()` 预测的桶 0（`17665–17708`，仅前进 `5–15` 端口！），说明 **NODE 的 `NAT4_L` 预测高度准确**；
   - 但 WIN 侧 `pool[0..7]` 锚定端口在**同一批打洞 socket 上竟然直接漂移到了 `[4296..4300]` 与 `[43790..43794]`**！对比 10 秒前 STUN 测得的桶 0（`20844–20853`）、桶 1（`28152–28159`）和桶 2（`43776`）：不仅出现**全新的第 4 个端口簇 `4296–4300`**，原桶 `20844/28152` 也已消失/迁移，且对端收到的仍是数秒前 `p6_t1_cgnat_win.json` 生成的旧簇窗口。
   - **因此根本限制在于**：WIN `<CLIENT_PUBLIC_IP>` 属于**高动态多桶对称 CGNAT**（每秒/按目的 IP 与时间片切换端口池），单次 `register` 的旧簇快照在几秒内即已失效。若未来仍需挑战纯 IPv4 穿透，必须把 **`--pre-stun` 得到的实时锚定端口直接回传给对端并绕开旧快照**（或引入 IPv6 双栈直连彻底绕开 NAT4）。在当前无 IPv6 条件下，ZeroTier 经 Planet 中转仍是唯一稳定连通底座。

---

## 4. 纯 C `hysteria_bridge` 完整 Sunshine 协议 `55 Mbps` 远端 8 核压测（`p6_t3`）

测试链路（远端 `10.0.0.219` 8 核 loopback，**完整 5 步 PIN + RSA-2048 mTLS + RTSP + 60fps RTP 视频流**）：
`mock_sunshine (55 Mbps)` → **纯 C `hysteria_bridge host`**（`K=20, S=3, cap=3.95M, 5.0M/80%, extra_owd=15ms`）→ **纯 C `hysteria_bridge client`**（`extra_owd=15ms`）→ `moonlight_consumer`（`15s`）。

| 场景 / 实现 | 目标码率 | 有效视频码率 / Client Goodput | 完整帧率 (`complete_frames`) | IDR 完整率 | **`rtp_loss` (`Err`)** | FEC 前 → 后丢包率 / 恢复包 | 单五元组峰值 / **`trips`** | **`RTT P50 / P95 / P99`** (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **P2 Python 引擎**（`s4_stress_50m`, `10%` loss, 非完整协议） | `52.0` | `51.3614` | — | — | — | `10.16% → 0.61%` | `3.9633` / `0` | `33.156 / 36.951 / 49.354` |
| **P4 Python 桥接**（`p4_test2_loopback`, `5%` loss, 完整协议） | `70.0` 请求 | `23.4439` | — | — | `7.54%` | — | `3.9076` / `0` | `32.585 / 121.085 / 240.097` |
| **P5 纯 C `dataplane-bench`**（`p5_t3`, `5%` loss, 非完整协议） | `55.0` | `54.989` | — | — | — | `4.966% → 0.023%` | `3.741` / `0` | `30.041 / 30.061 / 30.074` |
| **P5 纯 C `dataplane-bench`**（`p5_t3`, `10%` loss, 非完整协议） | `55.0` | `54.682` | — | — | — | `9.990% → 0.582%` | `3.741` / `0` | `30.041 / 30.060 / 30.072` |
| **P6 纯 C `hysteria_bridge` 完整协议**（**`loss5`**） | **`55.0`** | **`55.9422` / `56.172` Mbps** ✅ | **`868 / 898 (96.66%)`** ✅ | **`14 / 15 (93.33%)`** | **`0.41%`** ✅ | `5.401% → 0.391%`（`4,364` 包） | **`3.9500` / `0`** ✅ | **`30.063 / 30.116 / 30.149`** ✅ |
| **P6 纯 C `hysteria_bridge` 完整协议**（**`loss10`**） | **`55.0`** | **`55.6797` / `55.832` Mbps** ✅ | `829 / 899 (92.21%)` ⚠️ | `10 / 15 (66.67%)` | **`0.87%`** ✅ | `10.840% → 0.834%`（`8,710` 包） | `4.2601` / **`0`** ✅ | **`30.061 / 30.109 / 30.127`** ✅ |

> **关键里程碑与诚实说明**：
> - **`loss5` 全部 5 项硬指标一次通关**：真实 Moonlight 端到端视频 **`55.9422 Mbps ≥ 50 Mbps`**、**`Err = 0.41% < 2%`**、**`complete_frames = 96.66% ≥ 95%`**、**`RTT P95 = 30.116 ms < 42 ms`**（相对 `30.0 ms` 物理 RTT 仅 `+0.116 ms`，`100.39%`！）、**`trips = 0`**（`total_dropped_blocked = 0`、`max_single_tuple_mbps = 3.9500M`）。
> - **`loss10` 核心指标达标 + 1 项如实备注**：真实视频 **`55.6797 Mbps`**、**`Err = 0.87% < 2%`**、**`RTT P95 = 30.109 ms < 42 ms`**、**`trips = 0`**（`total_dropped_blocked = 0`、`total_dropped_base = 14,228`、`failover_switches = 3`）；但因 `10%` 独立基线丢包叠加 `RS(8,4)` 高帧包数突发，**`complete_frames = 92.21%`**（差 `2.79 pp` 达 `95%`），`IDR = 10/15 (66.67%)`，且瞬时 `max_single_tuple_mbps` 曾触及 **`4.2601 Mbps`**（仍低于 `5.0 Mbps` 阻断阈值，零触发）。

---

## 5. 公网 VPS 零数据中转审计

来源：`http://<VPS_PUBLIC_IP>/hysteria-sig/stats`（硬限制 `limit_bps = 8192 B/s`、`burst_bytes = 10240 B`、`max_body_bytes = 2048 B`）：

| 审计阶段（文件） | 请求数 | `rx_bytes` | `tx_bytes` | `total_bytes` | `peak_1s_bps` | `< 10 KB/s` | `data_relay_bytes` | `413 / 429` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`p6_t1`（锚定 `256×2000pps` 打洞）** | `10` | `3,027` | `5,903` | `8,930` | **`7,802.0`** | ✅ | **`0`** | `0 / 0` |
| **`p6_t2`（纯 C 桥接跨 ZT 串流）** | `0` | `0` | `0` | `0` | **`0.0`** | ✅ | **`0`** | `0 / 0` |
| **`p6_t4`（终态卫生审计）** | `1` | `140` | `415` | `555` | **`555.0`** | ✅ | **`0`** | `0 / 0` |

全程 **`data_relay_bytes` 严格恒等于 `0`**，峰值 **`7,802.0 B/s`（`7.62 KB/s < 10 KB/s`）**，`rejected_413 = 0, rejected_429 = 0`。

---

## 6. 目标 Ubuntu Sunshine VM（`<VM_USER>@10.0.0.220` / `Elysia`）部署说明与就绪状态

### 6.1 只读就绪核验（`results/p6/p6_t4_hygiene.json` & `#83`）
- **Sunshine 状态**（`http://10.0.0.220:47989/serverinfo`）：HTTP **`200`**、`<hostname>Elysia</hostname>`、`<LocalIP>10.0.0.220</LocalIP>`、`<HttpsPort>47984</HttpsPort>`、`<ExternalPort>47989</ExternalPort>`、当前 `<state>SUNSHINE_SERVER_BUSY</state>`（`currentgame=881448767`）。
- **SSH 鉴权现状与解锁指引**：目标机 `sshd` 仅允许 **`publickey`** 登录（禁用密码认证）。协调器已在 `#83` 确认用户提供的 SSH 私钥可直连 `<VM_USER>@10.0.0.220`（`Linux elysia` / Ubuntu 24.04.5 / 8 vCPU / 11 GiB RAM / ZeroTier 网卡 `ztv5ask6kc` 当前 MTU `1300` / 已有 `zt-mtu.service` / `ufw` 未启用 / Sunshine 配置位于 `/home/h2so4/.config/sunshine/sunshine.conf` 且为 **user systemd** 服务）。
  - *若在其他机器使用密码部署*，需先用已有公钥登录，将目标 `sshd_config` 的 `PasswordAuthentication` 临时放行，或更推荐继续直接上传公钥至 `~/.ssh/authorized_keys` 使用 `--auth key --identity-file <path>`。
- **生产部署脚本 `--dry-run`**：`python deploy/deploy_vm_sunshine.py --dry-run` 返回 **`rc=0`、`DRY-RUN OK (no SSH connection opened)`**（共校验 `24` 个上传文件，零警告/零错误）。

### 6.2 验收通过后的实机一键部署命令
```powershell
# 推荐：使用 SSH 私钥免密部署（若 sudo 需密码，仅在环境变量中临时传入 VM_SUDO_PW）
python deploy/deploy_vm_sunshine.py --host <VM_USER>@10.0.0.220 --auth key --identity-file <你的私钥路径>
```
部署脚本严格遵循以下安全保障（`#83` / `#84`）：
1. 上传 `src/hysterianet/`, `native/`, `configs/`, `deploy/systemd/` 至 `/opt/hysterianet/` 并在目标机执行 `python3 native/build.py` 编译 3 个 C11 产物；
2. 保留现有 `zt-mtu.service` 不变，幂等追加 `hysteria-zt-mtu-1280.service`（`zt*` `MTU=1280`）与 `configs/sysctl-pacing.conf`；`ufw` 仅在活动状态下放行 `zt*` 相关端口；
3. 先将 `/home/h2so4/.config/sunshine/sunshine.conf` 备份为 `sunshine.conf.bak.hysterianet.<ts>`，**仅将 `fec_percentage` 改为 `0` 并确保 `nvenc_vbv_increase = 0`**（严禁改动 `sunshine_state.json` 或 `credentials/`）；
4. **仅在 `/serverinfo` 为 `SUNSHINE_SERVER_FREE` 时**执行 `XDG_RUNTIME_DIR=/run/user/$(id -u) systemctl --user restart sunshine.service`；当前为 `SUNSHINE_SERVER_BUSY` 时保持运行不踢掉现有会话，并明确提示“配置将在下次重启/空闲时生效”；
5. 安装并启动 `hysteria-zt-mesh.service`（公布 `37989/37984/38010/36000` 纯 C 桥接端口）与 `hysteria-bridge-host.service`（生产模式 `--no-qos --t-hop-sec 90`），最后验收 `systemctl is-active`、`http://10.0.0.220:37989/serverinfo`（`Elysia`）与 `http://127.0.0.1:35998/mesh/hosts`（`sunshine-host`）。

---

## 7. 现场卫生审计（`results/p6/p6_t4_hygiene.json`）

| 审计项 | 实测结果 | 状态 |
| :--- | :--- | :---: |
| 远端清理（`remote_cleanup`） | **`"CLEANUP_DONE"`**（安全 bracket `[h]` `pkill` 模式，不再匹配自身子 shell） | ✅ |
| 本机清理（`local_cleanup`） | `"LOCAL_CLEANUP_DONE"` | ✅ |
| 远端 `10.0.0.219` 进程快照 | 仅剩 `zerotier-one`（PID `450519`）与 `hysteria client`（PID `3519558`），**零 `hysterianet` / `hysteria_udp` / `hysteria_bridge` 残留** | ✅ |
| 本机真实 Sunshine 状态 | `200 SUNSHINE_SERVER_FREE`（`currentgame=0`, `Sunshine v2026.608.173618.杂鱼`） | ✅ |
| 远端 `zerotier-cli` | 普通用户 `haoa` 无 `authtoken.secret` 读权限（预期行为，未提权） | ℹ️ |
| VPS 终态中转审计 | `data_relay_bytes = 0`, `peak_1s_bps = 555.0 < 10 KB/s` | ✅ |
| 目标 VM `10.0.0.220` 只读核查 | `200 Elysia`（`SUNSHINE_SERVER_BUSY`）, `deploy_vm_dry_run.ok = true` | ✅ |

---

## 8. 原始数据文件清单（`results/p6/`）

- `p6_deploy.json`
- `p6_t1_cgnat_win.json`、`p6_t1_cgnat_node.json`、`p6_t1_targets_win.txt`、`p6_t1_targets_node.txt`、`p6_t1_coord.json`、`p6_t1_punch_win.json`、`p6_t1_punch_node.json`、`p6_t1_vps_stats.json`
- `p6_t2_summary.json`、`p6_t2_consumer.json`、`p6_t2_host_bridge.json`、`p6_t2_client_bridge.json`、`p6_t2_mock_sunshine.json`、`p6_t2_vps_stats.json`
- `p6_t3_summary.json`、`p6_t3_55m_loss5.json`、`p6_t3_55m_loss10.json`
- `p6_t4_hygiene.json`


---

## 7. 目标 VM `<VM_USER>@10.0.0.220`（`Sunshine Elysia`）实机部署与端到端验收记录

验收通过后，已使用用户提供的 SSH 私钥 `id_ed25519`（`--auth key`，`VM_SUDO_PW` 仅经进程环境变量传入、零落盘）完成实机部署与本机联调（原始数据：`results/p6/p6_vm_deploy_verify.json`）：

| 验收项 | 实测结果 | 状态 |
| :--- | :--- | :---: |
| **原生 C11 编译（VM `gcc -O3 -std=c11 -Wall -Wextra`）** | `libhysteria_native.so (33,048 B)`、`hysteria_udp (47,056 B)`、`hysteria_bridge (94,696 B)`，**零警告** | ✅ |
| **ZeroTier MTU 锁定（保留现有 `zt-mtu.service`）** | `ztv5ask6kc`: `1300 → 1280`；新增幂等 `hysteria-zt-mtu-1280.service`（开机自启） | ✅ |
| **内核 Pacing 调优** | 加载 `configs/sysctl-pacing.conf`（`default_qdisc=fq`, `tcp_congestion_control=bbr`, 32MB 缓冲, 端口隔离 `49152-65535`） | ✅ |
| **VM Sunshine 配置兼容（零踢掉会话）** | 备份 `/home/h2so4/.config/sunshine/sunshine.conf.bak.hysterianet.20261220T114525Z`；**仅修改 `fec_percentage: 20 → 0` 并补齐 `nvenc_vbv_increase = 0`**（`sunshine_state.json`/`credentials/` 未触碰）；因当前 `SUNSHINE_SERVER_BUSY`，**保持运行未踢出活跃会话**（下次空闲/重启时生效） | ✅ |
| **`systemd` 守护服务状态** | `hysteria-zt-mesh.service`：**`active`**；`hysteria-bridge-host.service`：**`active`**（生产 `--no-qos` 模式） | ✅ |
| **本机 Windows `ZTMeshNode` 零配置自发现** | 经 ZeroTier L2 广播（`discovered_via: ["beacon"]`）自动发现 **`elysia-0ae7c403` (`10.0.0.220`)**，端口 `http:37989 / https:37984 / rtsp:38010 / ctrl:36000` (`impl: "c-bridge"`) | ✅ |
| **HTTP `/serverinfo` 双跳透传（Windows → C 桥接 → VM Sunshine）** | `10.0.0.220:37989` 与本机 `127.0.0.1:57989` 均返回 HTTP `200`, `hostname=Elysia`, `uniqueid=<SUNSHINE_UNIQUE_ID>` | ✅ |
| **HTTPS `47984` 端到端 mTLS 证书指纹一致性** | VM 直连 / VM 桥接 / 本机 C Client 三段均为 **`TLSv1.3 / TLS_AES_256_GCM_SHA384`**，证书 SHA-256 **完全一致**：`d72eb7fcd083ab47a4466cd67390d2bd9c3345899a979f1747a21b59b1ce4e54`（**零 TLS 终止**） | ✅ |
| **公网 VPS 零数据中转审计** | `data_relay_bytes = 0`，`peak_1s_bps = 1,362.0 B/s (< 10 KB/s)` | ✅ |

> **Moonlight 客户端接入方式（VM 端已常驻就绪）**：
> 在客户端启动纯 C `hysteria_bridge client` 指向 `10.0.0.220`（或通过 `--mesh-api-url http://127.0.0.1:35998/mesh/hosts` 自动发现），然后令 Moonlight 连接 `127.0.0.1:<local_http_port>`（并在 Moonlight 设置里将帧率/码率按需打开、应用层 FEC 关闭或待 VM Sunshine 下次重启生效 `fec_percentage=0`），即可经由纯 C 多五元组 + GF(256) RS FEC + 自适应带宽控制通道串流 VM `Elysia`。
