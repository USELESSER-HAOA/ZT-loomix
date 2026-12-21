# 00 — HysteriaNet 总架构设计、双层路线图与验收手册

> **文档定位**：本文为 `HysteriaNet` 仓库的总控架构文档，汇总并统一协调以下专项规范与落地配置模板：
> - [`01-nat4-traversal-and-signaling.md`](./01-nat4-traversal-and-signaling.md) — 中国跨网 NAT4 穿透、零中转 VPS 控制面与 ZeroTier 集成
> - [`02-anti-qos-and-transport.md`](./02-anti-qos-and-transport.md) — 抗跨网 UDP QoS、多五元组分流、传输伪装、MTU 与包级混淆
> - [`03-flow-control-fec-and-streaming.md`](./03-flow-control-fec-and-streaming.md) — 拥塞控制、微突发平滑、超低延迟流式 FEC 与编码协同
> - `configs/` — 可直接落地的 ZeroTier、Linux/OpenWrt `sysctl`/`tc`、VPS 零中转规范与 Windows 调优模板

---

## 1. 目标口径澄清与总览可行性结论

### 1.1 关键需求口径澄清

| 目标项 | 原始描述 | 工程修正与主验收口径 | 硬性红线 |
| :--- | :--- | :--- | :--- |
| **持续串流带宽** | ≥ 50 Mbps（含 4K60 / 2K120 H.265 / AV1 I 帧突发） | 有效净视频码率 $R_{\text{app}} \ge 50\text{ Mbps}$（叠加封装与 FEC 后物理出口线速 $63.14 \sim 112.25\text{ Mbps}$） | 必须满足宿主机真实上行容量约束 |
| **端到端延迟** | 原文写作“不低于物理延迟的 125%” | **明显系笔误**；全仓库统一按实际工程意图修正为：**端到端交互环路总延迟 ≤ 物理 RTT 的 125%（`RTT_e2e ≤ 1.25 × RTT_phys`，额外开销 ≤ +25%）** | 口径 A（交互环路）为主验收；口径 B（严格对称单向 OWD）作物理参考 |
| **公网 VPS 约束** | 流量结算受限，仅作控制面 | **严格零数据面中转（Zero Data-Plane Relay）**；全部常规遥测、切流、轮换与补洞均卸载至 P2P 内部信道 | 瞬时峰值 **< 10 KB/s**（硬闸门 `8 KB/s`），月度总流量 **< 50 MB/月** |
| **抗劣化范围** | 5% ~ 30% 随机与突发 UDP 丢包 + 低 ISP 单流阈值 | 多五元组拆分 + 主动跳变 + 自适应低延迟 FEC + Hybrid Brutal/时延梯度控制 | 严禁使用重传主导协议（TCP/BBRv1/朴素 KCP） |

### 1.2 总览可行性结论

**结论：在中国绝大多数跨网 NAT4 环境下，通过“多五元组主动跳变 + Hybrid Brutal/TWCC 时延梯度 + 流式 FEC + 编码器严格单帧 VBV / 无限 GOP（Tier 2 可选滚动 Intra-Refresh）+ 零中转 VPS 协同”可同时达成 `≥ 50 Mbps`、`≤ 125% 物理 RTT` 与 `VPS < 50 MB/月`；但必须正视四项物理边界：**

1. **短 RTT 链路（≤ 8 ms）**：+25% 额外预算仅 `≤ 2.0 ms`，必须压缩 FEC 窗口至 `W = 4~6` 且配合严格单帧 VBV（`nvenc_vbv_increase=0`）抑制帧尖峰（Tier 2 自研编码器/FFmpeg 直调可启用滚动 `Intra-Refresh`）；在 >20% 长突发丢包（$\bar{L}_B \ge 5$）下无法保证零残余丢包。
2. **15 ms 链路叠加 30% 重突发丢包**：若强开 `W = 16` 窗口，总 RTT 将升至 `20.68 ms`（**137.9%**，超标）；必须在“短窗口轻微残余丢包（`W = 8` → `123.1%`）”与“高抗突发放宽延迟”间做策略取舍。
3. **非对称家宽上行带宽**：50 Mbps 净视频在 L3（+66.7%）/ L4（+100%）档位下所需物理出口线速分别高达 **`93.54 / 112.25 Mbps`**；若被控端（Host）物理上行仅 60~80 Mbps，受香农信道容量限制，必须优雅降码率以优先保住 `≤ 125% RTT`。
4. **双端 `NAT4-IP`（无规律多出口 IP 轮询）且无 IPv6**：在零中转硬约束下，纯 IPv4 无法稳定预测目标公网 IP 完成直连穿透，必须依赖 **IPv6 双栈逃生通道**。

---

## 2. 系统总体拓扑与核心时序

### 2.1 双平面物理拓扑（零 VPS 数据面中转）

```mermaid
flowchart TB
    subgraph VPS["公网 VPS（严格零数据面中转：硬限速 8 KB/s, 月流量 15.66~37.43 MB < 50 MB）"]
        P1["RFC 5780 探针 1<br/>(IP1:34781/UDP)"]
        P2["RFC 5780 探针 2<br/>(IP2 或 IP1:34782/UDP)"]
        SIG["hysteria-sig 协调器<br/>TCP + Noise_IK (:44300)<br/>保活 120~180s"]
        MOON["ZeroTier Moon (仅 Tier 1 可选)<br/>UDP :9993 包长分级 2+2 KB/s<br/>严禁 pylon / TCP Relay"]
        GUARD["nftables + tc 64kbit 硬闸门<br/>+ 60s 采样熔断守护"]
    end

    subgraph SiteA["站点 A：Host 端（Windows Sunshine / Linux 网关）"]
        SUN["Sunshine Host<br/>fec_percentage=0, packetsize=1200<br/>无限GOP + nvenc_vbv_increase=0"]
        ZTA["ZeroTier One (zt0 MTU=1280)<br/>VL1 Salsa20/Poly1305 保持开启<br/>禁 trustedPathId / 禁 TCP Relay"]
        HNA["HysteriaNet 引擎 / 网关卸载<br/>Hybrid Brutal + GCRA Pacer + FEC<br/>EDPF-WDRR + 48B 头部流掩码<br/>活跃 K=6 (4~8) + 热备 S=2"]
        NATA["运营商 CGNAT-A (NAT4)"]
    end

    subgraph SiteB["站点 B：Client 端（Windows Moonlight / Linux 网关）"]
        MLT["Moonlight Client<br/>packetsize=1200, 低延迟步调"]
        ZTB["ZeroTier One (zt0 MTU=1280)<br/>单隧道接入 10.240.0.0/24"]
        HNB["HysteriaNet 引擎 / 网关卸载<br/>SW-RLNC/RS 解码 + 有界重排<br/>TWCC 轻量反馈 + 输入双发直通"]
        NATB["运营商 CGNAT-B (NAT4)"]
    end

    SUN --- ZTA
    ZTA --- HNA
    HNA --- NATA
    MLT --- ZTB
    ZTB --- HNB
    HNB --- NATB

    HNA <-->|"超低频控制信令 & 步进探测<br/>(TCP+Noise_IK, < 10 KB/s)"| SIG
    HNB <-->|"超低频控制信令 & 步进探测<br/>(TCP+Noise_IK, < 10 KB/s)"| SIG
    HNA -.->|"启动/校准探测"| P1
    HNA -.->|"启动/校准探测"| P2
    HNB -.->|"启动/校准探测"| P1
    HNB -.->|"启动/校准探测"| P2
    ZTA -.->|"受限认证控制帧"| MOON
    ZTB -.->|"受限认证控制帧"| MOON

    NATA <==>|"P2P 直连多五元组数据面 (K=6, 弹性 4~8)<br/>63.14~112.25 Mbps 含 FEC；纯 UDP 主模式 / FakeTCP 兜底<br/>含 100% 常规遥测、轮换与热备补洞 (VPS = 0 B)"| NATB
```

### 2.2 冷启动穿透与 Make-Before-Break 热切时序

```mermaid
sequenceDiagram
    participant A as HysteriaNet-A (Host)
    participant S as VPS hysteria-sig (≤8KB/s)
    participant B as HysteriaNet-B (Client)

    Note over A,B: 阶段 1：IPv6 双栈优先评估与 RFC 5780 探测（仅冷启动/全断执行）
    A->>S: TCP+Noise_IK REGISTER + 3x Cristian 时间同步
    B->>S: TCP+Noise_IK REGISTER + 3x Cristian 时间同步
    A->>S: 双探针采样 (5 对) -> 判定 NAT4-L / PBA / R
    B->>S: 双探针采样 (5 对) -> 判定 NAT4-L / PBA / R
    S-->>A: PUNCH_PLAN(seed, window W, T_punch = now + maxRTT/2 + 80ms)
    S-->>B: PUNCH_PLAN(seed, window W, T_punch = now + maxRTT/2 + 80ms)

    Note over A,B: 阶段 2：两阶段 TTL 限跳开洞 + 协同打洞（先通 1 条主控流）
    A->>A: T_punch - 100ms: TTL = h_nat+1~2 静默开洞 (≤500 pps)
    B->>B: T_punch - 100ms: TTL = h_nat+1~2 静默开洞 (≤500 pps)
    A->>B: T_punch: TTL=64 紧凑握手 (HMAC 校验)
    B->>A: T_punch: TTL=64 紧凑握手 -> 命中主控五元组 #0

    Note over A,B: 阶段 3：P2P 零 VPS 裂变补足池 (活跃 K=6 + 热备 S=2)
    A<<->>B: 经主控流 #0 协调补打活跃 #1..#5 及热备 #6..#7 (VPS 流量 = 0 B)
    A<<->>B: 开启 50 Mbps 串流 + TWCC 反馈 + 键鼠双发直通

    Note over A,B: 阶段 4：主动轮换 (T_hop=90s±18s / B_hop=150MB) 或 L2 黑洞热切 (< 1 RTT)
    A->>B: 经正常子流发 SWITCH_PREPARE(old=#2, new=#6, epoch+1)
    B-->>A: SWITCH_ACK(#6 可达)
    A->>B: 双发重叠窗 (20~50 ms, stream_seq 去重) -> 权重切换 0->1
    A->>A: old=#2 排空 (2×RTT_max) 后停发保活, 进入 240s 静默冷却池
    A<<->>B: 后台异步经 P2P 补打 1 条新热备流替代 #6 (VPS 流量 = 0 B)
```

---

## 3. ZeroTier 集成策略与双层落地路线图

### 3.1 ZeroTier 单隧道解耦原则与五道“零 VPS 中转”硬锁

- **保持单一虚拟直连隧道**：外层 `HysteriaNet` 已经负责多五元组分流、主动跳变、EDPF-WDRR 调度与流式 FEC。上层 ZeroTier **严禁**再开启 `balance-rr` / `balance-aware` 做双层条带化（会导致状态冲突与乱序爆炸）；ZeroTier 通过 `virtual.<peer_id>.try: ["10.240.0.2/9993"]` 锚定本地隧道入口。
- **严禁启用 `trustedPathId`**：ZeroTier 的 `trustedPathId` 会**完全禁用 VL1 加密与认证**，导致载荷明文外泄（因为 `HysteriaNet` 仅对前 `48 B` 做头部流掩码，不对载荷二次加密）。因此 `configs/zerotier-local.conf` 严格省略 `trustedPathId`，**保留原生 Salsa20/12 + Poly1305 端到端加密**。
- **五道零中转纵深防御锁**（详见 [`01` §5.2](./01-nat4-traversal-and-signaling.md) 与 [`configs/vps-signaling-spec.yaml`](../configs/vps-signaling-spec.yaml)）：
  1. `local.conf` 强制 `allowTcpFallbackRelay: false`、`portMappingEnabled: false`、锚定 `virtual.<id>.try`；
  2. 客户端网关 `nftables` 对官方 Planet/VPS Moon `UDP:9993` 限速 `8 KB/s`；
  3. **VPS 端包长分级硬闸门**（单向配额之和严格 **`8 KB/s`**：Moon `< 256 B` 限 `2 KB/s` + `≥ 256 B` 限 `2 KB/s` + 信令 TCP `3 KB/s` + 探针 UDP `1 KB/s`，突发和 `≤ 10 KB`）+ `tc` `64 kbit` 出口硬顶（严禁 `pylon`）；
  4. **Fail-Closed**：全五元组断裂时隧道仅丢包或缓存 `≤ 30 ms`，绝不将流量回退至 VPS；
  5. VPS 60s 字节计数熔断守护（`> 10 KB/s` 10s 均速或 **`> 1.6 MB/日`**（`48 MB/月 < 50 MB/月`）自动 lockdown 仅留 SSH）。

---

### 3.2 Tier 1：立即可部署的开源组合栈

适合 **1 天内快速验证并投入使用**，优先在双端前级各部署一台 Linux/OpenWrt 软路由或迷你主机卸载网络栈（Windows PC 保持 100% 原生干净栈，零驱动与反作弊冲突）：

| 层次 | 选型组件 | 关键配置与仓库模板 | 角色与限制说明 |
| :--- | :--- | :--- | :--- |
| **身份与虚拟 L2** | ZeroTier One（可选自建 Moon） | [`configs/zerotier-local.conf`](../configs/zerotier-local.conf) | `zt0` MTU 锁死 `1280 B`；保留 VL1 加密；禁 TCP Relay |
| **VPS 控制面** | 自建轻量协调器 + 受限 Moon | [`configs/vps-signaling-spec.yaml`](../configs/vps-signaling-spec.yaml) | 硬限速 `8 KB/s`、包长分级放行、自动熔断 |
| **多五元组与穿透** | 多实例 UDP 绑定脚本 / 按需切换 `phantun`（Rust FakeTCP） | Linux `nftables` 精准 DROP RST + `NOTRACK`（`41000-41999`） | 主推纯 UDP 跳变；仅 L3 全局封 UDP 时切 `phantun` |
| **前向纠错（FEC）** | `UDPspeeder`（块状 `RS(k,m)`） | 配合多子流条带化形成天然交错；`mtu=1280`、`k=8~16` | 注意：禁止与 Sunshine 默认 `fec_percentage=20` 叠加 |
| **内核与出口平滑** | Linux `sysctl` + `tc` (`fq` / `cake`) | [`configs/sysctl-pacing.conf`](../configs/sysctl-pacing.conf)、[`configs/tc-pacing.sh`](../configs/tc-pacing.sh) | `fq` `maxrate` 仅作单流上限；全局整形用 `cake diffserv4`（Video tin 占 50%，空闲可借用） |
| **Windows 串流端** | Sunshine + Moonlight | [`configs/windows-endpoint-tuning.ps1`](../configs/windows-endpoint-tuning.ps1) | `fec_percentage=0`、`packetsize=1200`、无限 GOP + `nvenc_vbv_increase=0`（注：原版 Sunshine 无 `nvenc_intra_refresh`，滚动 Intra-Refresh 仅适用于 Tier 2 自研/FFmpeg 直调） |

> **Tier 1 局限**：开源组件间各自独立运行，缺少一体化 **SW-RLNC 滑窗 FEC**、**单流 Hybrid Brutal + TWCC 时延梯度联动**、以及 **48 B ChaCha20 头部流掩码**，在极端 30% 突发丢包 + 15 ms RTT 下表现略逊于 Tier 2，且多进程配置复杂度较高。

---

### 3.3 Tier 2：自研一体化 `HysteriaNet` P2P Underlay 守护进程规范

将打洞、多五元组池、混淆、SW-RLNC FEC、EDPF-WDRR 调度与 GCRA Pacer 收敛为单一高性能 Rust/Go 守护进程（Linux 优先配合 `SO_TXTIME` + 可选 eBPF `XDP/TC` 接管 FakeTCP）。

#### (1) 二进制包头线协议格式（Wire Format）

所有纯 UDP 主模式报文统一采用 **`16 B` 固定头**（启用 `ANTI_CORRUPT_TAG` 时在 ZT 密文载荷之后、随机尾填充之前追加 **`4 B SipHash-2-4` 尾标签 Trailer**，总额外传输开销 **`20 B`**，固定头偏移保持不变，防脏包污染 FEC 矩阵；PPPoE `1492 B` 下最坏余量仍达 **`+89 B`**），严格对齐 [`02` §5.1](./02-anti-qos-and-transport.md)：

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Nonce (High 32b)                       |  Byte 0..3   (明文伪随机)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Nonce (Low 32b)                        |  Byte 4..7   (明文伪随机)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|Ver|Type |Flags|   Epoch (8b)  |     GlobalSeq (High 16b)      |  Byte 8..11  (掩码起点 offset=8)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|       GlobalSeq (Low 16b)     | FEC_W |FEC_Idx|  PadLen (7b)|R|  Byte 12..15 (PadLen: 0~127 B)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|              ZeroTier VL1 Header (27 B, 明文头)               |  Byte 16..42 (全程落入掩码)
|       [IV 8B | DstAddr 5B | SrcAddr 5B | Flags 1B | MAC 8B]   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|     ZeroTier Salsa20/12 Encapsulated Payload (前 5B 掩码)     |  Byte 43..47 掩码结束; 48..N 透传
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|     [可选] SipHash-2-4 Trailer (4 B, 当 Flags.bit0=1 时存在)   |  紧随 ZT 密文后 (覆盖 HN 元数据)
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           Zero-Latency Random Tail Pad (0 ~ 64 B)             |  视频 0~24 B; 控制 8~64 B; 严禁合包
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **掩码运算**：`keystream[0..63] = ChaCha20(Key_epoch, counter=0, nonce=Nonce_8B)`；发送前对 `packet[8..47]`（共 `40 B`：HN 头后 `8 B` + ZT VL1 头 `27 B` + 载荷首 `5 B`）执行 `XOR keystream[0..39]`，不对 `Byte 48..N`（ZT Salsa20 密文载荷）二次加密。
- **`Type(3)` 枚举**：`0=DATA_SRC`、`1=FEC_PARITY`（SW-RLNC 校验包）、`2=FAST_INPUT`（键鼠/音频双发直通，绕过 FEC 窗口）、`3=CTRL_P2P`（切流/补洞/TWCC 反馈，零 VPS 流量）、`4=PROBE`（子流 RTT/黑洞微探针）。
- **`Flags(3)`**：`bit0=ANTI_CORRUPT_TAG`、`bit1=PADDING_PRESENT`、`bit2=DUAL_SEND_OVERLAP`。

#### (2) 控制面信令 Schema（双通道分离）

**通道 B：VPS 超低带宽信令 Schema（JSON 示例；实际线协议用 Protobuf / 紧凑二进制封装在 TCP + `Noise_IK` 内）**

```protobuf
syntax = "proto3";
package hysterianet.sig.v1;

enum NatType {
  NAT_UNKNOWN = 0;
  NAT_EIM     = 1; // NAT1/2/3 或 IPv6
  NAT4_L      = 2; // 线性步进
  NAT4_PBA    = 3; // 端口块分配
  NAT4_R      = 4; // 纯随机
  NAT4_IP     = 5; // 多公网 IP 轮询 (建议走 IPv6 逃生)
}

message RegisterReq {
  bytes  node_id       = 1; // 5B ZeroTier Node ID 或 16B PubKey Hash
  uint32 proto_ver     = 2;
  bool   has_ipv6_gua  = 3;
  bytes  ipv6_gua      = 4; // 可选 16B IPv6 逃生地址
  uint32 ipv6_port     = 5;
  int64  t1_client_us  = 6; // Cristian 同步时间戳
}

message RegisterResp {
  int64 t2_vps_rx_us = 1;
  int64 t3_vps_tx_us = 2;
  uint32 keepalive_sec = 3; // 默认 120, 优化 180
}

message NatProfileReport {
  NatType nat_type      = 1;
  string  public_ip     = 2;
  int32   stride_med    = 3; // NAT4-L 步进中位数 Δp
  uint32  stride_iqr    = 4;
  uint32  window_s_eff  = 5; // 有效端口空间 S_eff / W
  uint32  base_port     = 6;
}

message PunchPlan {
  uint64 session_id       = 1;
  uint64 epoch_salt       = 2; // 双方共享打洞随机种子
  int64  t_punch_vps_us   = 3; // T_punch = now + max(RTT_A, RTT_B)/2 + 80ms
  uint32 matrix_n         = 4; // 本端 socket 数 (如 256 或 16~32)
  uint32 matrix_m         = 5; // 对端 socket 数
  uint32 max_probe_pps    = 6; // 硬限 <= 500 pps
  bool   use_ttl_preopen  = 7; // 阶段一 h_nat+1~2 静默开洞
  string peer_ip          = 8;
  NatType peer_nat_type   = 9;
  uint32 peer_base_port   = 10;
  uint32 peer_window      = 11;
}
```

**通道 A：P2P 内部零 VPS 信令 Schema（`Type=CTRL_P2P`，全部常规遥测与切流均走此处）**

```json
{
  "msg_type": "SWITCH_PREPARE | SWITCH_ACK | TWCC_FB | REPLENISH_REQ | REPLENISH_PLAN",
  "epoch": 42,
  "twcc_fb": {
    "win_ms": 10,
    "base_seq": 1048576,
    "subflow_stats": [
      { "id": 0, "owd_us": 15200, "jitter_us": 420, "loss_ewma": 0.08, "burst_len": 2.1, "dq_us": 650 }
    ]
  },
  "switch_cmd": {
    "old_subflow_id": 2,
    "new_subflow_id": 6,
    "reason": "PROACTIVE_HOP | SOFT_DEGRADE | HARD_BLACKHOLE",
    "overlap_ms": 30
  }
}
```

#### (3) 一体化核心状态机（端口跳变 + 三级劣化切换 + 自适应 FEC）

```mermaid
stateDiagram-v2
    state "子流五元组生命周期" as Subflow {
        PROBING --> WARMUP: 打洞/握手成功 (2~3 RTT)
        WARMUP --> STANDBY: 进入预热池 S_warm=2 (1 pkt/s)
        STANDBY --> ACTIVE: 热切晋升 (< 1 RTT)
        ACTIVE --> DRAIN: T_hop=90s±18s / B_hop=150MB / 劣化驱逐
        DRAIN --> COOLDOWN: 排空 2×RTT_max (60~100ms)
        COOLDOWN --> [*]: 停发保活, 隔离 240s (180~300s)
    }

    state "Hybrid Brutal + 自适应 FEC" as CC {
        HOLD --> DRAIN_RATE: d_q ∈ [2,5) ms 或 slope ≥ +10 ms/s
        DRAIN_RATE --> BACKOFF: d_q ≥ 5 ms 持续 ≥ 20 ms (降编码建议)
        BACKOFF --> HOLD: d_q < 1.5 ms 持续 200 ms (+5%/50ms 恢复)
        note right of HOLD
          纯丢包 (d_q < 2ms) 严禁降速!
          仅按快升慢降滞回切换 FEC L0~L4
          并触发单子流权重调优/驱逐
        end note
    }
```

---

## 4. 统一参数矩阵（与 `01`/`02`/`03` 及 `configs/` 100% 对齐）

### 4.1 协议、池规模、跳变与 VPS 预算统一表

| 参数域 | 参数项 | 统一默认值 | 允许区间 / 备注 | 对应来源与落地文件 |
| :--- | :--- | :---: | :--- | :--- |
| **MTU** | ZeroTier `zt0` 虚拟网卡 MTU | **`1280 B`** | 彻底替代默认 `2800 B`；性能档最高 `1340 B` | `02` §4、`tc-pacing.sh`、`windows-endpoint-tuning.ps1` |
| **MTU** | ZeroTier `physical.<cidr>.mtu` | **`1360 B`** | 外层 UDP 载荷上限；**严禁设 `trustedPathId`** | `01` §5.1、`zerotier-local.conf` |
| **MTU** | Moonlight/Sunshine `packetsize` | **`1200 B`** | 对应内层 IP 包 `L_ip = 1240 B` | `02` §4.3、`03` §6.4、`windows-endpoint-tuning.ps1` |
| **线长** | 典型单播 / 最坏 L3 `L_wire` | **`1334 B` / `1347 B`** | 含平均填充 `12 B`；`η_app = 1.1225` / `η_ip = 1.0863`（最坏） | `02` §2.1、`03` §0.2（统一口径） |
| **MTU 余量** | PPPoE `1492 B` 最坏余量 | **`+93 B`** (UDP/v4) | v6 `+73 B` / `phantun` v4 `+81 B` / v6 `+61 B` | `02` §4.2 |
| **子流池** | 活跃五元组 `K` | **`6`** | 弹性 `4 ~ 8`（L3/严苛省份自动扩至 `8`） | `01` §4.1、`02` §2.2、`03` §3.4 |
| **子流池** | 预热备用 `S_warm` | **`2`** | 可调 `2 ~ 3`（`< 100 B/s` P2P 保活） | `01` §4.1、`02` §2.2 |
| **限速硬顶** | 单五元组上限 | **`15 Mbps / 1,400 pps`** | `K=8` 时收紧至 `11 Mbps / 1,050 pps` | `02` §2.2 |
| **跳变** | 主动轮换周期 `T_hop` | **`90 s ± 18 s`** (UDP) | FakeTCP `180 s ± 36 s`（允许 `180~300 s`），错峰 `15 s` | `01` §4.2、`02` §2.3 |
| **跳变** | 主动轮换字节 `B_hop` | **`150 MB`** | 与 `T_hop` 双触发（先到先换） | `01` §4.2、`02` §2.3 |
| **冷却** | 旧五元组静默隔离期 | **`240 s`** | `180 ~ 300 s`；**严禁发保活包防续期** | `01` §4.1、`02` §1.4/2.3 |
| **劣化分级** | 三级切流触发判据 | 降权→驱逐→硬黑洞 | **软骤降**：`>30%` 丢包或 `>1.5×RTT` 连续 2 窗降权；**主动驱逐**：丢包骤升 `+15pp` 或 3 探针超时；**硬黑洞**：`300 ms / 20 包` 零回包或 `p_i ≥ 45%` 瞬切 | 统一整合 `01` §4.2、`02` §2.3、`03` §4.1 |
| **乱序控制** | 活跃子流时延差 `Δ_max` | **`Δ_RTT ≤ 4 ms`** | 等价 `Δ_OWD ≤ 2 ms`（严苛模式收紧至 `1.5 ms`） | `02` §2.4、`03` §4.2 |
| **重排** | 接收端重排超时 `T_reorder` | **`min(3 ms, 0.10×RTT)`** | **与 FEC 解码窗口合并**，严禁两段串联 | `02` §2.4、`03` §4.3 |
| **混淆** | 包头掩码与填充 | **`16 B` HN 头（可选 +4B Tag=20B）+ 前 `48 B` ChaCha20** | `PadLen(7)` 编码 `0~127 B`；尾部视频 `0~24 B` / 控制 `8~64 B` | `02` §5.1 |
| **控制面** | VPS 保活 / 限速 / 月流量 | **`120~180 s` / `8 KB/s` / `15.66~37.43 MB`** | TCP + `Noise_IK`，突发峰值 `7.08 KiB/s`（冗余后 `8.85 KiB/s`） | `01` §2.3、`vps-signaling-spec.yaml` |
| **端口隔离** | 本机专用端口段 | UDP `36000-40999` / FakeTCP `41000-41999` | OS 动态端口隔离至 `49152-65535`（IPv4+IPv6） | `sysctl-pacing.conf`、`windows-endpoint-tuning.ps1` |
| **应用协同** | Sunshine 关键项 | `fec_percentage=0`, `packetsize=1200` | `nvenc_vbv_increase=0`, `nvenc_preset=1`, `nvenc_split_encode=driver_decides`（仅 ≥4K+≥2 NVENC+HEVC/AV1 自动开启；原版无 `nvenc_intra_refresh`） | `03` §6.4、`windows-endpoint-tuning.ps1` |
| **黑名单安全** | ZeroTier `interfacePrefixBlacklist` | `["docker","veth","virbr","br-","wg"]` | 默认**不含** `"ppp"` / `"tun"`，防误伤 PPPoE WAN 或 `tun0` 隧道 | `01` §5.1、`zerotier-local.conf` |

### 4.2 统一带宽与自适应 FEC 矩阵（严格按净载荷 $R_{\text{app}} = 50\text{ Mbps}$、$L_d = 1200\text{ B}$、最坏 `L_wire = 1347 B` / `η_app = 1.1225` 核算）

| FEC 档位 | 触发丢包区间 | 参数 `(k, m)` / SW-RLNC | 冗余率 $r$ | 总 L3 线速 $R_{\text{wire}}$ | 总包率 (pps) | `K=6` 单流 | `K=8` 单流 |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **L0** | $p < 2\%$ | `RS(16, 2)` / `8D+1P` | +12.5% | `63.14 Mbps` | `5,859 pps` | `10.52 M / 977 pps` | `7.89 M / 732 pps` |
| **L1 轻度** | $2\% \le p < 5\%$ | `RS(16, 4)` / `4D+1P` | +25.0% | `70.16 Mbps` | `6,510 pps` | `11.69 M / 1,085 pps` | `8.77 M / 814 pps` |
| **L2 中度** | $5\% \le p < 10\%$ | `RS(12, 4)` / `3D+1P` | +33.3% | `74.83 Mbps` | `6,944 pps` | `12.47 M / 1,157 pps` | `9.35 M / 868 pps` |
| **L3 重度** | $10\% \le p < 20\%$ | `RS(12, 8)` / `3D+2P` | +66.7% | `93.54 Mbps` | `8,681 pps` | `15.59 M / 1,447 pps` → 建议扩 `K=8` | **`11.69 M / 1,085 pps`** |
| **L4 极限** | $20\% \le p \le 30\%$ | `RS(10, 10)` / `1D+1P` | +100.0% | **`112.25 Mbps`** | `10,417 pps` | `18.71 M / 1,736 pps` → 必须扩 `K=8` | **`14.03 M / 1,302 pps`** |

*(注：若物理线路为典型单播 `VERB_FRAME` `1334 B` 而非最坏 `VERB_EXT_FRAME` `1347 B`，实际带宽再低约 `1.0%`。常规单流硬顶 `15 Mbps / 1,400 pps` 下 `L3/L4 @ K=8` 均在安全水位内；若遭遇严苛省份 `11 Mbps / 1,050 pps` 单流限制，则需进一步扩至 `K=10` 或按上行容量同步下调 $R_{\text{app}}$。同时 `L3/L4` 须校验 Host 真实上行 ≥ `100~120 Mbps`，否则按香农容量优雅降码率。)*

### 4.3 端到端延迟预算汇总表（口径 A：交互环路总 RTT ≤ 125% 物理 RTT）

引自 [`03` §5.1](./03-flow-control-fec-and-streaming.md)（50 Mbps、严格单帧 VBV + 无限 GOP 防 IDR 风暴或 Tier 2 滚动 Intra-Refresh、重排与 FEC 合并、输入上行双发直通；按较严 `L_d = 1300 B` 窗口上限估算，实际 `1200 B` 再省 `~8%` 窗口耗时）：

| 物理 RTT 场景 | FEC 窗口配置 | 下行总增量 $\Delta\text{OWD}_{\text{dl}}$ | 上行输入增量 $\Delta\text{OWD}_{\text{ul}}$ | 总增量 $\Delta\text{RTT}$ | 125% 预算上限 | 总 RTT 占比 | 判定 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **8 ms（极短边界）** | `W=4` | `1.73 ms` | `0.20 ms` | **`1.93 ms`** | `2.00 ms` | **`124.1%`** | ⚠️ 贴边达标 |
| **15 ms（稳态推荐）** | `k=8` | `3.11 ms` | `0.35 ms` | **`3.46 ms`** | `3.75 ms` | **`123.1%`** | ✅ 达标 |
| **15 ms（极限 30% 突发）** | `W=16` | `5.28 ms` | `0.40 ms` | **`5.68 ms`** | `3.75 ms` | **`137.9%`** | ❌ 超标（需权衡） |
| **30 ms（默认推荐）** | `k=12` | `4.80 ms` | `0.45 ms` | **`5.25 ms`** | `7.50 ms` | **`117.5%`** | ✅ 达标 |
| **30 ms（极限 30% 突发）** | `W=16` | `6.28 ms` | `0.50 ms` | **`6.78 ms`** | `7.50 ms` | **`122.6%`** | ✅ 达标 |
| **50 ms（高鲁棒）** | `W=16` | `7.03 ms` | `0.60 ms` | **`7.63 ms`** | `12.50 ms` | **`115.3%`** | ✅ 达标 |
| **50 ms（强突发）** | `W=24` | `9.94 ms` | `0.70 ms` | **`10.64 ms`** | `12.50 ms` | **`121.3%`** | ✅ 达标 |

---

## 5. 故障模式运行手册（Runbook）

| 故障现象 | 快速定位指标 | 根因诊断 | 标准化处置动作 |
| :--- | :--- | :--- | :--- |
| **1. 单五元组黑洞（画面周期卡顿或单流 100% 丢包）** | `subflow[i].loss == 1.0` 且 `≥ 2` 条其他子流健康 | 触发 ISP L2 五元组 Policing / 黑洞惩罚（30~180 s） | ① 立即将权重置 `0`，`< 1 RTT` 晋升热备 `S_warm`；② 旧流彻底**停发保活**隔离 `240 s`；③ 若频繁发生（`< 60 s` 即黑洞），将 `K` 扩至 `8`、单流限顶收紧至 `11 Mbps / 1,050 pps`，将 `T_hop` 缩至 `60 s ± 12 s` |
| **2. NAT 步进突变 / 打洞连续失败** | `PUNCH_PLAN` 连续 3 波超时，或 `NAT4-L` 样本 IQR 骤增 | 晚高峰 CGNAT 并发噪声飙升、光猫双层 NAT 或切换为 `NAT4-R` / `NAT4-IP` | ① 检查光猫是否处于桥接模式；② 核对双端是否有 IPv6 GUA 可切双栈逃生；③ 自动放宽窗口至 `NAT4-R` `256×256`（`≤ 500 pps`）并检查 MPLS 是否导致 TTL 预开洞失效（自动回退 `TTL=64` 低速探测） |
| **3. MTU 黑洞（小包 ping 通，一开串流就断）** | `ping -M do -s 1252` 不通或分片计数上涨 | ZeroTier `zt0` 被重置回 `2800 B` 或 Sunshine `packetsize` 留默认 `1392` | ① 双端重跑 `tc-pacing.sh --zt-iface <zt>` / `windows-endpoint-tuning.ps1`；② 校验 ZeroTier Controller 网络配置 `mtu: 1280` 与 `sunshine.conf` `packetsize = 1200`；③ 若遇二次 PPPoE/校园网（MTU `1420`），关闭随机填充并将 `packetsize` 临时降至 `1160` |
| **4. 双端同时劣化 / 全部子流失效** | `≥ K - 1` 条活跃子流同时 `HARD_BLACKHOLE` 且 `d_q` 飙升或全超时 | 光猫重拨换 IP、CGNAT 主备倒换或 L3 级全局 UDP 阻断 | ① **严格 Fail-Closed（绝不切 VPS 中转）**；② 经 VPS 重做 RFC 5780 探测确认是否换 IP；③ 若 TCP 探针通而全端口新建 UDP 均丢包，切换 `phantun` FakeTCP 模式；④ 若为双端真实链路拥塞（`d_q ≥ 5 ms`），触发 `BACKOFF` 降编码码率至 `35~40 Mbps` |
| **5. FakeTCP 握手后秒断 / 游戏反作弊报错** | 抓包见本地发 `TCP RST` 或 Windows 反作弊拦截驱动 | Linux `nftables` 漏配 RST DROP/`NOTRACK`，或 Windows 误用 `WinDivert` | ① Linux 确认 `tcp sport 41000-41999` RST 丢弃且 `fw4` 放行 `UNTRACKED` 状态；② Windows 立刻卸载 `WinDivert`，改用**前级 Linux/OpenWrt 网关卸载**或切回纯 UDP 多五元组跳变 |
| **6. VPS 流量异常告警 / 触发熔断** | `in_/out_moon_large_drop` / `in_/out_sig_drop` 计数猛增，日流量 **`> 1.6 MB`** | ZeroTier 意外经 Moon 中转数据帧或客户端 bug 狂发探测 | ① 确认 `lockdown` 已阻断 `9993/44300/34781/34782`；② 在客户端运行 `zerotier-cli peers` 检查对端路径是否为 `RELAY` 而非 `10.240.0.2`；③ 修复 `local.conf`（禁 `allowTcpFallbackRelay`）与 `nftables` 锁 2 后再手动恢复 |

---

## 6. 基准测试与验收方案

### 6.1 验收矩阵与 `tc netem` 实验室仿真

在两台 Linux 网关（或 VM）间搭建封闭实验链路，用 `tc netem` 精准模拟跨网延迟与 **随机 + Gilbert-Elliott 突发丢包**：

```bash
# 场景 A：30 ms 物理 RTT（每向 15 ms）+ 15% 随机丢包（双端对称执行）
sudo tc qdisc replace dev eth1 root netem delay 15ms 1ms distribution normal loss 15%

# 场景 B：30 ms 物理 RTT + Gilbert-Elliott 突发丢包 (p_mean=20%, 平均突发 L_B=5)
#   p_gb = 5.0%, p_bg = 20.0%  -> tc netem loss gemodel <p> <r> <1-h> <1-k>
#   对应: p=5%, r=20%, 1-h=100% (坏态全丢), 1-k=0% (好态零丢)
sudo tc qdisc replace dev eth1 root netem delay 15ms 1ms loss gemodel 5% 20% 100% 0%

# 场景 C：50 ms 物理 RTT (每向 25 ms) + 极限 30% 突发丢包 (p_mean=30%, L_B=4)
#   p_gb = 10.71%, p_bg = 25.0%
sudo tc qdisc replace dev eth1 root netem delay 25ms 1.5ms loss gemodel 10.71% 25% 100% 0%

# 场景 D：15 ms 物理 RTT (每向 7.5 ms) + 10% 轻突发 (L_B=3)
#   p_gb = 3.70%, p_bg = 33.33%
sudo tc qdisc replace dev eth1 root netem delay 7.5ms 0.5ms loss gemodel 3.70% 33.33% 100% 0%
```

### 6.2 必测验收项清单（Go / No-Go Criteria）

1. **PMTU 零分片校验**：
   - 内层：`ping -M do -s 1252 <对端ZT_IP>`（Windows：`ping -f -l 1252`）连续 100 包 0% 丢包；
   - 外层：`ping -M do -s 1464 <对端公网IP>` 连续 100 包 0% 丢包。
2. **持续 UDP Pacing 吞吐与丢包率（`iperf3`）**：
   ```bash
   # 服务端（Client 端内层 ZeroTier IP）
   iperf3 -s -p 5201
   # 发送端（Host 端经 ZeroTier 隧道发 50 Mbps、1200B 定长 UDP、持续 60s）
   iperf3 -c <对端ZT_IP> -u -b 50M -l 1200 -t 60 --get-server-output
   ```
   - **验收线**：场景 A/B/D 下实测有效吞吐 **`≥ 50 Mbps`**、内层接收丢包率 **`< 1.0%`**（场景 C 极限 GE 30% 下 SW-RLNC 目标 `< 0.5%`）、抖动 `P99 < 3 ms`。
3. **125% 物理 RTT 验收（并发带载延迟）**：
   - 在 `iperf3 -u -b 50M` 满载压测期间，同时从 Client 向 Host 发送 `100 pkt/s` 模拟输入小包（`64 B` UDP echo / `sockperf ping-pong` 或 `fping -i 10 -c 300`），记录 `P50 / P95 / P99` 往返 RTT：
     - `15 ms` 基线（`k=8`）：`P95 ≤ 18.75 ms`；
     - `30 ms` 基线（`k=12~16`）：`P95 ≤ 37.50 ms`；
     - `50 ms` 基线（`W=16~24`）：`P95 ≤ 62.50 ms`。
4. **Make-Before-Break 故障注入测试**：
   - 在串流运行中，用 `nftables` 人工 `DROP` 其中 1 条活跃五元组模拟 L2 黑洞：验证 `HysteriaNet` 在 **`< 1 RTT`** 内无缝晋升热备流、画面零冻结、旧流 `240 s` 内零保活发包。
5. **零 VPS 数据面中转硬审计**：
   - 在 1 小时满载 `50 Mbps`（累计发送 `22.5 GB` 视频）压测前后，读取 VPS `nftables` 与网卡字节计数器：
     - **验收线**：VPS 新增总流量 **`< 1 MB / 小时`**，任意 1 秒峰值 **`< 10 KB/s`**，且 `moon_large_drop` / `sig_drop` 无异常爆发。
6. **真机 Sunshine / Moonlight 串流体验验收**：
   - 启用 4K60 或 2K120 HEVC/AV1 @ `50 Mbps` 开启 Moonlight 性能浮层，验证：无 `Lower your bitrate` 提示、解码网络丢包 `< 0.5%`、网络延迟与基线 `RTT_phys` 之比满足 **`≤ 125%`**、场景突变无 IDR 突发卡顿。
