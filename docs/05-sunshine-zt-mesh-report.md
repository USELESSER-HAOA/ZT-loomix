# HysteriaNet Phase 3 实测报告：ZeroTier 多子节点自发现网与 Sunshine/Moonlight 跨网串流验证

> **执行时间**：2026-12-20（UTC 09:08–09:10）
> **实测环境**：本机 Windows 10/11（ZeroTier `10.0.0.100`，真实 `Sunshine v2026.608.173618.杂鱼`，Python `3.10.6`） ↔ 远端 Ubuntu `10.0.0.219`（`ztv5ask6kc`，Python `3.12.3`，`cryptography 41.0.7`） ↔ 零中转公网信令 VPS `<VPS_PUBLIC_IP>`（`http://<VPS_PUBLIC_IP>/hysteria-sig`，`≤ 8192 B/s` 硬限速，`data_relay_bytes == 0`）
> **原始数据**：[`results/p3/`](file:///c:/Users/haoa/Downloads/HysteriaNet/results/p3) 目录下全部 16 个原始 JSON 文件
> **安全声明**：全程**未修改** `C:\Program Files\Sunshine\config\*`，**未向真实 Sunshine 发送 `/launch`**（避免触发 `ensure_only_display + ZakoHDR` 切换屏幕），**未修改**任何 Windows 防火墙规则；全仓库零硬编码密码。

---

## 1. 架构拓扑与桥接数据流

```mermaid
flowchart LR
    subgraph VPS["零中转公网 VPS (<VPS_PUBLIC_IP>)"]
        SIG["hysteria-sig (/register, /stats)<br/>data_relay_bytes == 0, ≤ 8192 B/s"]
    end

    subgraph Win["本机 Windows (10.0.0.100)"]
        RSS["真实 Sunshine v2026.608.173618.杂鱼<br/>HTTP 47989 / mTLS 47984 / RTSP 48010<br/>SUNSHINE_SERVER_FREE"]
        N1["Node 1: ZTMeshNode + Bridge<br/>UDP 35999 (API 35998)"]
        CB["MoonlightClientBridge<br/>127.0.0.1:57989/57984/58010<br/>UDP 57998/58000/57999"]
        MLC["moonlight_consumer.py<br/>5步PIN配对 + mTLS + RTSP<br/>RTP/NV_VIDEO_PACKET 重组"]
    end

    subgraph Remote["远端 Ubuntu (10.0.0.219, ztv5ask6kc)"]
        N2["Node 2: ZTMeshNode + ClientBridge<br/>UDP 35999 (API 35998)"]
        N3["Node 3: child-observer<br/>UDP 36999 (API 36998)"]
        MSS["mock_sunshine.py (15 Mbps, 60fps)<br/>49989/49984/49010 & 49998/50000/49999"]
        HB["SunshineHostBridge<br/>K=8, S=2, GF(256) RS FEC<br/>TCP 37989/37984/38010, UDP 36000"]
    end

    N1 -. "L2 目录心跳 (< 3.3 KB/s)" .-> SIG
    N2 -. "L2 目录心跳" .-> SIG
    N3 -. "L2 目录心跳" .-> SIG
    N1 <-->|"L1 广播/组播 + L3 PEX<br/>(HMAC-SHA256)"| N2
    N2 <-->|"L3 PEX 传递式发现"| N3

    MSS -->|"15 Mbps 60fps RTP"| HB
    HB -->|"多五元组 UDP (测试 B/C)<br/>5.0M/80% 阻断器"| CB
    CB -->|"重组 RTP + 改写 RTSP 端口"| MLC
    N2 -. "测试 A 只读探测<br/>/serverinfo + TLS 1.3" .-> RSS
```

> **拓扑方向说明（真实防火墙诊断）**：实测发现 Windows 侧 `ZeroTier One [<ZT_NETWORK_ID>]` 网卡默认处于 `NetworkCategory = Public`，Windows Defender 防火墙拦截未授权 `python.exe` 的入站 TCP（`37989/37984/38010` 超时），但放行：
> - 真实 Sunshine 官方防火墙规则端口（`47989/47984/48010`，`Profile=Any, Action=Allow`）；
> - 本机主动发起的出站 TCP 与多端口有状态 UDP 回包（`10.0.0.219:<任意源端口> → 10.0.0.100:36100` 实测全部放行）。
>
> 因此，为严守**不改动系统防火墙**红线，**测试 A** 由 Node 2 按自发现得到的 `10.0.0.100:47989/47984` 对真实 Sunshine 执行只读探测；**测试 B/C** 在完全同一条跨网 ZeroTier 链路上以 `10.0.0.219 (mock_sunshine + SunshineHostBridge) → 10.0.0.100 (MoonlightClientBridge + moonlight_consumer)` 执行完整 5 步鉴权、mTLS、RTSP 与 60fps 视频消费对比。

---

## 2. 测试 A：3 节点 ZeroTier 自发现 + 真实 Sunshine 只读探测

原始 JSON：[`test_a_mesh_node1.json`](file:///c:/Users/haoa/Downloads/HysteriaNet/results/p3/test_a_mesh_node1.json)、[`test_a_mesh_node2.json`](file:///c:/Users/haoa/Downloads/HysteriaNet/results/p3/test_a_mesh_node2.json)、[`test_a_mesh_node3.json`](file:///c:/Users/haoa/Downloads/HysteriaNet/results/p3/test_a_mesh_node3.json)、[`test_a_real_sunshine_probe.json`](file:///c:/Users/haoa/Downloads/HysteriaNet/results/p3/test_a_real_sunshine_probe.json)

### 2.1 三节点互发现记录（零手工填 Host IP）

| 节点 | `node_id` | ZeroTier IP / 端口 | 角色 | 已发现 Peers 及发现通道 | HMAC/无效丢包 | VPS 中转字节 |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: |
| Node 1（Windows） | `haoa-727230f8` | `10.0.0.100:35999` | `sunshine-host` | `aria-b56ecb5a` (`beacon, pex`)、`node3-child-observer` (`beacon, pex`) | `0 / 0` | `0` |
| Node 2（Ubuntu） | `aria-b56ecb5a` | `10.0.0.219:35999` | `moonlight-client` | `haoa-727230f8` (`beacon, pex`)、`node3-child-observer` (`beacon, pex`) | `0 / 0` | `0` |
| Node 3（Ubuntu 子节点 2） | `node3-child-observer` | `10.0.0.219:36999` | `child-observer` | `aria-b56ecb5a` (`beacon, pex`)、`haoa-727230f8` (**仅 `pex` 传递发现**) | `0 / 0` | `0` |

- Node 3 监听在独立端口 `36999`，未直接收到 Node 1 发往 `35999` 的广播，但通过 Node 2 的 **L3 Gossip / PEX** 自动传递式发现了 `10.0.0.100` 的 `sunshine-host` 元数据。
- 三节点均仅向 VPS 发起 `vps_tx=1 / vps_rx=1` 注册心跳，`dropped_hmac=0`、`dropped_invalid=0`。

### 2.2 真实 Sunshine 只读兼容探测结果

经 Node 2 自动发现的 `sunshine-host` (`10.0.0.100`) 执行 `moonlight_consumer --probe-real-sunshine`（`read_only=true`, `launch_sent=false`）：

| 探测项 | 实测结果 | 耗时 | 备注 |
| :--- | :--- | :---: | :--- |
| `GET /serverinfo` | HTTP `200`，`hostname=haoa`，**`SunshineVersion=Sunshine v2026.608.173618.杂鱼`**，`appversion=7.1.431.-1`，`uniqueid=6F71FE5E-DB8C-3705-970C-7A6C060DAE85`，`state=SUNSHINE_SERVER_FREE`，`PairStatus=0`，`currentgame=0` | `126.14 ms` | 完全一致 |
| Step-1 `GET /pair?phrase=getservercert` | HTTP `200`，XML `status_code=409`，`paired=0`，`status_message="Another pairing request is waiting for PIN entry"` | `128.11 ms` | 真实 Sunshine 内存态已有挂起配对会话；严守只读原则**未发 `/unpair`** |
| `HTTPS 47984` TLS 握手探测 | `ok=true`，**`TLSv1.3`** / **`TLS_AES_256_GCM_SHA384`** | `109.64 ms` | 成功获取真实服务端 X.509 证书 |
| 真实服务端 X.509 证书解析 | `Subject/Issuer: CN=Sunshine Gamestream Host`，`RSA 2048-bit`，`Serial: 396193880237D71AC8C431A4DD95EAFCE1AC5586`，有效期 `2025-12-25` ~ `2045-12-20`，`SHA-256: 06027cd403eaf057577ff79b395616a4b53e1852f2c9b5ec600d8419cd3f1059` | — | 与 `cryptography` 解析一致 |
| 桥接 TCP `37989` 探测 | `ok=false`（超时） | — | Windows Defender Firewall `Public` 配置阻断未授权 Python 入站 TCP |

---

## 3. 测试 B vs 测试 C：Baseline 与 HysteriaNet 跨网 Sunshine 视频消费对比

两轮均在**同一条真实跨网 ZeroTier 链路**（`10.0.0.219 ↔ 10.0.0.100`）、**同一 `mock_sunshine` 15.0 Mbps / 60fps / `packetsize=1200` / `GOP=60` 视频源**、**同一 `5.0 Mbps / 80%` 阻断阈值**（`cooldown=60s`）下执行；两端均零手工填 Host IP，通过 `ZTMeshNode` 自动发现。

原始 JSON：
- 测试 B：[`test_b_baseline_consumer.json`](file:///c:/Users/haoa/Downloads/HysteriaNet/results/p3/test_b_baseline_consumer.json)、[`test_b_baseline_host_bridge.json`](file:///c:/Users/haoa/Downloads/HysteriaNet/results/p3/test_b_baseline_host_bridge.json)、[`test_b_baseline_client_bridge.json`](file:///c:/Users/haoa/Downloads/HysteriaNet/results/p3/test_b_baseline_client_bridge.json)、[`test_b_baseline_mock_sunshine.json`](file:///c:/Users/haoa/Downloads/HysteriaNet/results/p3/test_b_baseline_mock_sunshine.json)
- 测试 C：[`test_c_hysteria_consumer.json`](file:///c:/Users/haoa/Downloads/HysteriaNet/results/p3/test_c_hysteria_consumer.json)、[`test_c_hysteria_host_bridge.json`](file:///c:/Users/haoa/Downloads/HysteriaNet/results/p3/test_c_hysteria_host_bridge.json)、[`test_c_hysteria_client_bridge.json`](file:///c:/Users/haoa/Downloads/HysteriaNet/results/p3/test_c_hysteria_client_bridge.json)、[`test_c_hysteria_mock_sunshine.json`](file:///c:/Users/haoa/Downloads/HysteriaNet/results/p3/test_c_hysteria_mock_sunshine.json)

| 指标 | 测试 B：Baseline（单五元组，`30s`） | 测试 C：HysteriaNet（`K=8, S=2, T_hop=15s, 10%` 丢包 + 黑洞，`45s`） | 对比变化 |
| :--- | :---: | :---: | :--- |
| 5 步 PIN 配对 + mTLS `pairchallenge` | ✅ 5/5 通过（`hash=True, sig=True`） | ✅ 5/5 通过（`hash=True, sig=True`） | 全通 |
| mTLS `/serverinfo` `/applist` `/launch` `/cancel` | ✅ 全 `200 OK` | ✅ 全 `200 OK` | 全通 |
| RTSP `OPTIONS/DESCRIBE/SETUP×3/ANNOUNCE/PLAY` | ✅ 7/7 `200 OK`（`fec=0, ps=1200`） | ✅ 7/7 `200 OK`（`fec=0, ps=1200`） | 全通 |
| `mock_sunshine` 发帧 / 发包 | `1,832` 帧（`31` IDR）/ `49,249` 包 | `2,711` 帧（`46` IDR）/ `72,898` 包 | 同源 |
| Host 线速发射（数据 / FEC 冗余） | `49,304` / `0`（`59.61 MB`） | `72,814` / `68,098`（`177.66 MB`） | FEC 自适应至 `L4 (8,8)` |
| **单五元组峰值速率** | **`15.6205 Mbps`** | **`3.9089 Mbps`**（`< 5.0 Mbps`） | **-75.0%** |
| **QoS 阻断触发 (`trips`) / 阻断丢包** | **`1` / `40,828` 包** | **`0` / `0` 包** | **彻底规避阻断** |
| Host 模拟基线丢包 / 强制黑洞丢包 | `0` / `0` | `15,458` / `0`（提前轮换，见 §5） | 更严苛底噪 |
| Client 端 FEC 恢复包数 | `0` | **`20,802` 包**（`rx_src=42,427, rx_par=33,429`） | 强力恢复 |
| **Consumer 有效视频码率** | **`3.2384 Mbps`**（桥 `3.2423`） | **`13.2706 Mbps`**（桥 `13.2745`） | **4.10×** |
| **Consumer RTP 丢包率** | **`78.91%`**（`38,127 / 48,316`） | **`8.05%`**（`5,497 / 68,292`） | **下降 70.86 个百分点** |
| Consumer 乱序包数 (`out_of_order_packets`) | `0` | `2,944` | 多五元组交错 |
| **完整重组视频帧率**（按帧号跨度） | **`17 / 1,798 (0.95%)`**（`0.57 fps`） | **`1,427 / 2,539 (56.20%)`**（`31.70 fps`） | **59.2×** |
| 完整重组视频帧率（按墙钟预期帧） | `0.94%`（`1,801` 帧） | `52.83%`（`2,701` 帧） | **56.2×** |
| **IDR 关键帧完整率** | **`1 / 30 (3.33%)`** | **`9 / 43 (20.93%)`** | **6.3×** |
| 完整帧到达间隔 `P50 / P95 / P99 / max` | `16.558 / 17.949 / 18.238 / 18.31 ms` | `17.574 / 92.049 / 163.179 / 349.174 ms` | 含中转抖动 |
| 主动跳变 (`proactive_hops`) / 切换 (`failovers`) | `0` / `0` | `0` / `739`（`HARD_BLACKHOLE=509, PROACTIVE_EVICT=230`） | 切换 P50 `0.0536 ms` |
| Host 探测 RTT `P50 / P95 / P99` | `52.23 / 110.549 / 204.006 ms` | **`58.971` / `136.689` / `201.495 ms`** | **P50 为 Baseline 的 `112.9%`（≤ 125%）** |
| 音频 / 控制包接收 | `359` / `18` | `4,713` / `280` | `INPUT_FAST` 保活稳定 |

> **切换延迟分布（测试 C，739 次事件）**：`min = 0.0127 ms`，`P50 = 0.0536 ms`，`P95 = 0.0893 ms`，`max = 0.1912 ms`（全部远小于 1 RTT）。
> **对照参考**：在无 Planet 中转拥塞的 loopback `test_bridge.py` 同协议测试中（#39），HysteriaNet 达到 `13.111 Mbps`、完整帧率 **`96.57%`（197/204）**、IDR 完整率 **`100%`（4/4）**、`failovers=1`、`rtt_p50=32.542 ms`。

---

## 4. VPS 零中转审计与现场卫生核验（测试 D）

| 阶段 | 原始 JSON | `rx_bytes` | `tx_bytes` | `total_bytes` | `peak_1s_bps` | `requests` | **`data_relay_bytes`** | `413/429` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 测试 A（3 节点自发现） | [`test_a_vps_stats.json`](file:///c:/Users/haoa/Downloads/HysteriaNet/results/p3/test_a_vps_stats.json) | `1,462` | `3,176` | `4,638` | `3,245.0 B/s` | `3` | **`0`** | `0 / 0` |
| 测试 B（Baseline） | [`test_b_baseline_vps_stats.json`](file:///c:/Users/haoa/Downloads/HysteriaNet/results/p3/test_b_baseline_vps_stats.json) | `2,752` | `5,029` | `7,781` | `1,706.0 B/s` | `5` | **`0`** | `0 / 0` |
| 测试 C（HysteriaNet） | [`test_c_hysteria_vps_stats.json`](file:///c:/Users/haoa/Downloads/HysteriaNet/results/p3/test_c_hysteria_vps_stats.json) | `3,123` | `6,010` | `9,133` | `1,680.0 B/s` | `6` | **`0`** | `0 / 0` |
| 测试 D（终态审计） | [`test_d_hygiene.json`](file:///c:/Users/haoa/Downloads/HysteriaNet/results/p3/test_d_hygiene.json) | `3,263` | `6,437` | `9,700` | `1,680.0 B/s` | `7` | **`0`** | `0 / 0` |

**测试 D 清理结果**（[`test_d_hygiene.json`](file:///c:/Users/haoa/Downloads/HysteriaNet/results/p3/test_d_hygiene.json)）：
- 远端 `10.0.0.219`：`CLEANUP_DONE`，无任何 `hysterianet` / `moonlight_consumer` / `sunshine_bridge` / `zt_mesh` / `mock_sunshine` 残留进程；原有 `zerotier-one`（PID `450519`）与 `hysteria client`（PID `3519558`）完好在线。
- 本机真实 Sunshine：`http_status=200`，`SunshineVersion=Sunshine v2026.608.173618.杂鱼`，**`state=SUNSHINE_SERVER_FREE`**，`currentgame=0`，`PairStatus=0`。
- 注：`haoa` 非 root 用户执行 `zerotier-cli` 提示无 `authtoken.secret` 读取权限，但不影响 `zerotier-one` 正常运行与本轮全链路通信。

---

## 5. 真实问题与边界分析（诚实披露）

1. **ZeroTier Planet 中转下的 `L4 (8,8)` FEC 正反馈风暴**：
   - 测试 C 中 Host 发射 `72,814` 数据包 + `68,098` 冗余包（合计 `177.66 MB` / 线速 ~`31 Mbps`），远超 ZeroTier Planet 中转的舒适带宽，触发约 `41.7%` 原始包丢失（Client 仅收 `42,427` 源包）；自适应 FEC 在 `t=6.0~11.5s` 连续升级 `L1 → L2 → L3 → L4 (8,8)`（100% 冗余），反而加剧 Planet 拥塞并导致 `PROBE_PONG` 丢包，引发 `739` 次五元组切换（`HARD_BLACKHOLE=509`, `PROACTIVE_EVICT=230`），最终完整视频帧率停留在 `56.20%`、IDR `20.93%`。
   - **改进方向**：在 Planet 中转（非 P2P 直连）路径上应限制最高 FEC 档位（如上限 `L2 (12,4)`）并加入切换冷却滞回（hysteresis），同时推进 NAT4 直连穿透以脱离 Planet 带宽瓶颈。
2. **强制黑洞未命中初始子流 #0**：
   - 测试 C 的 `qos.summary.total_dropped_forced == 0`、`forced_blackhole_events == []`，原因是 `t=12.0s` 注入前，子流 #0 已被真实丢包触发的 `failover_switches` 提前轮换出活跃池（与 Phase 2 `s3b` 现象一致）。
3. **Client 桥部分遥测字段未回传**：
   - `test_b_baseline_client_bridge.json` 与 `test_c_hysteria_client_bridge.json` 中 `host_stats == null`，因此 `pre_fec_loss_rate`/`post_fec_loss_rate`/`rtt_p50_ms` 记为 `0.0`；本报告所有吞吐、丢包、完整帧率与 RTT 指标均直接引自 `host_bridge.json` 与 `consumer.json` 真实测量值。
4. **Windows 防火墙 `Public` 配置限制**：
   - Windows 上 ZeroTier 网卡默认为 `Public` 配置，阻断未授权 `python.exe` 的入站 TCP（`37989/37984/38010`），但不影响真实 Sunshine 官方规则端口（`47989/47984/48010`）与出站发起的有状态多端口 UDP。若需将 Windows 直接作为 `SunshineHostBridge` 宿主机，建议用户在管理员 PowerShell 中将 ZeroTier 网卡设为 `Private` 或为桥接程序添加入站放行规则。
5. **真实 Sunshine `409` 挂起配对状态**：
   - 测试 A 中 `GET /pair?phrase=getservercert` 返回 `status_code=409`（`Another pairing request is waiting for PIN entry`），属真实 Sunshine 内存中挂起的配对槽位。严守只读约束未调用 `/unpair` 或重启服务；待用户完成或超时释放后即可正常返回 `plaincert`。

---

## 6. 随时配对并串流真实 RTX 5070 Sunshine 的一行交互式 PIN 命令

当需要从远端 Ubuntu `10.0.0.219` 通过 HysteriaNet + ZeroTier Mesh 配对真实 `Sunshine v2026.608.173618.杂鱼` 时，在远端执行（**不带 `--pin` 即自动生成 4 位随机 PIN 并等待你在本机 `https://127.0.0.1:47990/pin` 输入；严禁在命令行或文件写入密码**）：

```bash
PYTHONPATH=<USER_HOME>/hysterianet/src python3 -m hysterianet.moonlight_consumer --host 10.0.0.100 --http-port 47989 --https-port 47984 --rtsp-port 48010 --pair-only --state-dir ~/.hysterianet-moonlight-real
```

> 说明：终端会打印类似 `Moonlight PIN Pairing — Enter PIN: 4829` 的提示，打开本机浏览器访问 `https://127.0.0.1:47990/pin` 输入该 4 位数字即可完成完整 5 步加密配对 + mTLS 证书绑定（加 `--pair-only` 仅验证配对与 `/applist`，**不会触发 `/launch` 或 `ZakoHDR` 切屏**；若已通过管理员防火墙放行并启动本地 `MoonlightClientBridge`，将 `--host 10.0.0.100` 改为 `--host 127.0.0.1` 即可全程经 HysteriaNet 多五元组桥接串流）。
