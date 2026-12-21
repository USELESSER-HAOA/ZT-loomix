# 01 — 中国跨网 NAT4 穿透、零中转控制面与 ZeroTier 集成方案

> **性能目标与关键口径澄清**：
> - **持续串流带宽**：≥ 50 Mbps（含 4K60 / 2K120 H.265 / AV1 I 帧突发场景）。
> - **端到端延迟**：**≤ 物理 RTT 的 125%**（即额外处理与传输开销 **≤ +25%**）。*注：原始需求表述为“不低于物理延迟的 125%”，明显系笔误；本系列文档统一按工程实际意图“不超过物理延迟的 125%（`RTT_e2e ≤ 1.25 × RTT_phys`）”设计与验收。*
> - **硬约束（零 VPS 数据面中转）**：公网 VPS 仅承载超低带宽控制面（严格 **< 10 KB/s**、**< 50 MB/月**），任何情况下**严禁**承担串流数据中转。
> - **与兄弟文档的参数协同基准**：活跃并行子流默认 **$K = 6$**（弹性区间 $K = 4\text{--}8$），热备预热池默认 $S_{\text{warm}} = 2$ 条（统一区间 `2~3`），主动轮换周期 `T_hop = 90 s ± 18 s`（FakeTCP 模式 `180 s ± 36 s`，允许 `180~300 s`）或单流累计 `B_hop = 150 MB` 双触发、错峰 `15 s`，旧五元组冷却隔离期 `240 s`（区间 `180~300 s`，停发保活防续期）；内层 ZeroTier 虚拟网卡 MTU 锁定 **`1280 B`**（对应物理隧道 UDP 载荷上限 `physical.<CIDR>.mtu` 建议设 `1360 B` 以容纳 VL1 封装头且全链路零分片，逐层字节预算见 `02-anti-qos-and-transport.md`）。

---

## 1. 中国运营商（CT/CU/CMCC）CGNAT 与对称型 NAT（NAT4）行为分类

按照 **RFC 4787（UDP）**、**RFC 5382（TCP）** 与 **RFC 5780（NAT 行为发现）** 标准，NAT 的核心行为由**映射规则（Mapping）**与**过滤规则（Filtering）**二维正交定义。中国家庭宽带与 4G/5G 蜂窝网络中常被俗称为 “NAT4” 的环境，实际上对应多种不同可穿透难度的 CGNAT 组合：

| RFC 5780 类型 | 映射行为 | 过滤行为 | 俗称 | 可预测性与跨网对打难度 |
| :--- | :--- | :--- | :--- | :--- |
| Full Cone | EIM（端点无关映射） | EIF（端点无关过滤） | NAT1 | 极易（单包直通） |
| Restricted Cone | EIM | ADF（地址相关过滤） | NAT2 | 易（单次互发即可） |
| Port Restricted Cone | EIM | APDF（地址+端口相关过滤） | NAT3 | 中（同步发包即可） |
| **Symmetric（线性步进）** | **APDM（端口按固定步进 $\Delta p$ 递增）** | APDF | **NAT4-L** | **较难（可步进预测 + 窄窗多 Socket 打洞）** |
| **Symmetric（哈希/随机）** | **APDM（伪随机/加密哈希分配）** | APDF | **NAT4-R** | **极难（依赖生日攻击矩阵 + 精确时间窗协同）** |
| **Symmetric（多 IP 池轮询）** | **APDM + 公网 IP 轮换** | APDF | **NAT4-IP** | **极端困难（单靠端口预测失效，需 IPv6 逃生或换网/重拨）** |

### 1.1 CT / CU / CMCC 典型行为特征分析

中国电信（CT）、中国联通（CU）、中国移动（CMCC）各省城域网的 CGNAT 设备（华为 Eudemon/CGN、中兴、H3C、Juniper MS-MPC/AMS 等）及软件栈策略差异极大，实际跨网部署中呈现出以下典型特征：

1. **地址空间与多级 NAT**：
   - 大多数家宽/手机宽带接入 `100.64.0.0/10`（RFC 6598 CGNAT 私网段），并常叠加上层光猫路由模式 + 二级用户路由器，形成 **“家用 NAT（NAT3）→ 运营商 CGNAT（NAT4）”的双层 NAT**。
   - 工程上必须在穿透前尽量将光猫改桥接（消除家用额外一层端口随机化与会话表上限），仅保留单个可控网关/终端直接面对运营商 CGNAT。
2. **线性端口步进（Port Stride, $\Delta p$）**：
   - 常见于部分电信/联通省网老一代 CGNAT 或特定 NAT444 策略。连续向不同 `(dst_ip, dst_port)` 发起出站流时，映射的外部端口呈现近似线性关系：
     $$p_{i+1} \equiv p_i + \Delta p \pmod{S_{\text{pool}}}$$
     常见步进值 $\Delta p \in \{1, 2, 4, 8\}$（部分设备按偶/奇分片分配导致 $\Delta p = 2$）。
   - **干扰因素**：由于同 CGNAT 公网 IP 上同时承载数百个宽带用户并发建链，实际观测到的端口差会叠加**并发噪声 $\varepsilon$**：
     $$p_{\text{next}} = p_{\text{base}} + \Delta p + \varepsilon, \quad \varepsilon \sim \text{高拥塞时段偏向大整数偏移}$$
     因此步进预测只能缩小搜索窗口 $W$（例如从 $65535$ 缩至 $128\text{--}512$），而不能假设“精确单点命中”。
3. **随机端口分配（Random / Hash APDM）与多 IP 池轮询**：
   - 现代移动（CMCC）固移融合 CGNAT 与新版电信/联通设备大量启用 **Port Block Allocation（PBA，端口块分配）+ 块内随机分配** 或 **五元组哈希映射**。
   - **关键利好（PBA 特性）**：部分采用 PBA 的 CGNAT 会为同一内网用户预先分配一个连续端口块（例如块大小 `64 / 128 / 256 / 512`）和固定出口公网 IP。即便块内随机分配，其有效端口空间 $S_{\text{eff}}$ 也会从 `65535` 剧烈收缩至块大小（`256~1024`）！控制面探测时必须同时评估映射端口的 **最小/最大跨度与公网 IP 一致性**。
   - **极端恶化（IP-Rotating Symmetric NAT）**：部分省网移动蜂窝/校园网对不同目的 IP 使用不同公网出口 IP 轮询。此时若仅依赖“VPS 看到的出口 IP”作为打洞目标 IP，几乎必然失败，必须尝试识别多 IP 池子网或直接切换 IPv6 双栈逃生通道。
4. **Hairpinning（发夹弯回环）行为**：
   - 同城域网 / 同 BRAS / 同 CGNAT 实例下的两个终端互相访问对方映射公网 `(IP, Port)` 时，部分运营商设备禁用 Hairpinning 或对其施加极低速率限制。
   - **跨网场景影响**：跨省跨运营商（如 CT ↔ CMCC、CU ↔ CT）流量走骨干网/城域网互联出口（IX / 直连 peering），**不触发 Hairpinning**；同城域网测试时若打洞成功但双向不通，应首先排查 Hairpinning 是否被禁用（此时可尝试 IPv6 直连或探测双方是否同属一个内网/CGNAT 段）。
5. **会话表空闲超时与并发上限**：
   - 运营商 CGNAT 典型 **UDP 会话超时**：`30~120 s`（部分移动网紧缩至 `20~30 s`）；**TCP `ESTABLISHED` 超时**：`300~3600 s`（远长于 UDP）；**TCP `SYN_SENT` 半开超时**：`30~120 s`。
   - 运营商 CGNAT 单用户端口配额通常为 `256~2048` 并发连接（PBA 场景下可能低至 `128~512`）。因此生日攻击打洞矩阵的并发 Socket 数 $N$ **绝不能无限放大**，否则会耗尽本用户 CGNAT 端口配额并连带中断家中正常上网业务。

### 1.2 IPv6 双栈逃生通道 vs 纯 IPv4 NAT4 对打边界

| 评估维度 | IPv6 双栈逃生通道（首选快速通道） | 纯 IPv4 NAT4 对打（兜底必选路径） |
| :--- | :--- | :--- |
| **地址可达性** | CT/CU/CMCC 家宽与手机广泛下发 `/60` 或 `/56` PD（公网 GUA，无 NAT 映射转换） | `100.64.0.0/10` 多级 CGNAT，无公网 IPv4 |
| **防火墙阻断模型** | **依然存在有状态 SPI 防火墙**（光猫/路由器/部分移动省网阻断未经出站触发的入站 UDP/TCP SYN），但**端口保持 1:1 不变** | APDM 映射 + APDF 过滤，映射端口动态变化且可能随机 |
| **打洞复杂度** | 极低：双方通过控制面交换 GUA IPv6 与监听端口后，同步互发 1~3 个包即可打穿 SPI 防火墙 | 高：需步进预测 / 生日攻击矩阵 / Simultaneous TCP Open |
| **跨网 UDP QoS** | **不能豁免**！中国跨网 IPv6 与 IPv4 共享骨干拥塞与运营商 UDP 限速/阻断策略 | 同右，且更容易因高频打洞探测触发五元组黑洞 |
| **何时失效 / 边界** | ① 一端为纯 IPv4 环境（老旧企业网/酒店/部分出租屋宽带）；② 光猫强制拦截 IPv6 入站且无法配置；③ 运营商对 IPv6 跨网特定路由绕远导致 RTT 劣于 IPv4 | 双端均为 `NAT4-IP`（无规律多出口 IP 轮询）且无 IPv6 时，物理上无法在零中转约束下可靠建立直连 |

**工程决策顺序（连接建立状态机）**：
1. **探测 IPv6 双栈连通性与 RTT 对比**：若双端均具备全局 IPv6 且 $\text{RTT}_{\text{v6}} \le 1.15 \times \text{RTT}_{\text{v4}}$，优先直接走 **IPv6 + SPI 同步打洞**（仍完整保留 `02`/`03` 的多五元组分流、端口跳变、Pacing 与流式 FEC 抗丢包体系！）。
2. **纯 IPv4 NAT4 对打**：当任一端无 IPv6、或 IPv6 路由严重绕行导致延迟超标时，无缝切换至下文 **§2–§4** 的 IPv4 NAT4 零中转打洞体系。
3. **跨栈双通监控**：同一对端点可在控制面周期性（如每 10 分钟）同时评估 IPv6 与 IPv4 链路健康度，但**严禁**回退到 VPS 数据面中转。

---

## 2. 零中转公网 VPS 控制面架构与严格带宽预算

### 2.1 ZeroTier Moon 的角色与局限（为何单靠 Moon 无法穿透双端 NAT4）

在 ZeroTier VL1 架构中，Moon（用户自建根服务器，对应 `planet` 的补充节点）主要承担三类职责：
1. **身份与路径发现**（`VERB_WHOIS`、`VERB_HELLO`）；
2. **打洞协调通知**（`VERB_RENDEZVOUS` / `VERB_PUSH_DIRECT_PATHS`）；
3. **直连未建立或超时后的兜底数据帧中转**（`VERB_FRAME` / `VERB_EXT_FRAME`）。

**单靠 ZeroTier Moon 在中国双端 NAT4 环境下必定失败的 4 个根本原因**：
1. **地址-端口失真**：Moon 只能观测到 Peer A 和 Peer B **发往 Moon 公网 IP** 的外部映射 `(IP_A, Port_A_moon)` 和 `(IP_B, Port_B_moon)`。在对称型 NAT4（APDM）下，Peer A 向 Peer B 发包时会分配全新的 `Port_A_peer ≠ Port_A_moon`，Moon 下发的 `VERB_RENDEZVOUS` 地址本身就是失效目标。
2. **无 NAT 行为探测与步进预测**：ZeroTier 原生节点不具备 RFC 5780 双探针检测能力，无法区分线性步进（$\Delta p$）、PBA 端口块或随机分配，也无法预测下一个可用映射端口窗口。
3. **缺乏高精度时间协同与打洞矩阵**：ZeroTier 依赖单 Socket（默认 UDP 9993 及可选 secondaryPort）发送少量 `VERB_HELLO` 探测，既无 RTT 偏移对齐后的并发发包时序控制，也无多 Socket 生日攻击矩阵与 TTL 限制探测。
4. **最致命的风险——静默中转流量炸弹**：当直连路径因丢包超过 ZeroTier 的路径活动超时（源码常量 `ZT_PEER_ACTIVITY_TIMEOUT` 量级，通常在数十秒至两分钟级）或初始打洞失败时，ZeroTier 会**自动静默经由 Moon/Planet 转发所有 `VERB_FRAME` / `VERB_EXT_FRAME` 数据帧**。在 50 Mbps 串流下，仅仅 **8 秒** 的静默中转就会消耗 **50 MB** 流量，瞬间击穿 VPS 全月流量配额！

### 2.2 自建轻量级 Rendezvous / Signaling 协调器架构

因此，公网 VPS 上应部署一个极简的**自建协调器（`hysteria-sig`，Go/Rust 单二进制）**，负责全部 NAT 探测与打洞编排；ZeroTier 仅作为**上层虚拟二层组网与身份平面**存在（详见 §5）。

```mermaid
flowchart TB
    subgraph VPS["公网 VPS（严格零数据面中转：< 10 KB/s, < 50 MB/月）"]
        P1["Probe Endpoint 1<br/>(IP1:PortA)"]
        P2["Probe Endpoint 2<br/>(IP2:PortB 或 IP1:PortB)"]
        SIG["Rendezvous / Signaling 协调器<br/>TCP+Noise_IK (120s 保活)<br/>硬限速: 8 KB/s 令牌桶"]
        MOON["ZeroTier Moon (可选, Tier 1)<br/>仅控制帧, tc/nftables 硬限速 8 KB/s"]
    end

    subgraph PeerA["Peer A (CT/CU/CMCC NAT4)"]
        DA["HysteriaNet 守护进程<br/>(多 Socket 池 + TTL 探测 + FakeTCP/UDP)"]
        ZTA["ZeroTier One 节点"]
    end

    subgraph PeerB["Peer B (CT/CU/CMCC NAT4)"]
        DB["HysteriaNet 守护进程<br/>(多 Socket 池 + TTL 探测 + FakeTCP/UDP)"]
        ZTB["ZeroTier One 节点"]
    end

    DA <-->|"TCP/Noise 控制信令 (极低频)"| SIG
    DB <-->|"TCP/Noise 控制信令 (极低频)"| SIG
    DA -.->|"RFC 5780 步进探测"| P1
    DA -.->|"RFC 5780 步进探测"| P2
    DB -.->|"RFC 5780 步进探测"| P1
    DB -.->|"RFC 5780 步进探测"| P2
    ZTA -.->|"受限控制帧 (无数据中转)"| MOON
    ZTB -.->|"受限控制帧 (无数据中转)"| MOON
    DA <==>|"P2P 直连数据面 ≥ 50 Mbps<br/>(含 K=6 多五元组 + 内部遥测与切流信令)"| DB
```

#### (1) NAT 端口步进与 PBA 端口块探测协议
协调器至少监听**两个独立探针端口**（最佳实践是 VPS 绑定 **两个公网 IP** `(IP1:P1)` 与 `(IP2:P2)`；若 VPS 仅单公网 IP，则使用 `(IP1:P1)` 与 `(IP1:P2)` 探测 APDM 中的端口相关映射行为，但单 IP 无法严格区分 ADF 与 APDF 过滤行为，文档中需注明此物理限制）：
1. 客户端用同一本地源端口向探针 1 发送 `PROBE_REQ(seq=1)`，向探针 2 发送 `PROBE_REQ(seq=2)`：
   - 若返回外部端口 `p1 == p2` 且 `ip1 == ip2` → 判定为 **EIM（非对称 NAT1/2/3）**，无需端口预测。
   - 若 `p1 != p2` → 判定为 **APDM（对称型 NAT4）**。
2. 对 NAT4 终端，连续使用新源端口或按固定间隔向两组探针发起 $r = 5$ 对探测（间隔 `100 ms`），采集映射序列 $\{(ip_i, p_i)\}_{i=1}^{10}$：
   - **多公网 IP 检测**：统计不同 `ip_i` 集合大小；若 $> 1$ 且无规律，标记为 `NAT4-IP`（提示优先 IPv6 逃生）。
   - **步进 $\Delta p$ 与噪声 $\sigma_{\Delta p}$ 计算**：剔除最大/最小异常值后取中位数 $\Delta p_{\text{med}} = \text{median}(p_{i+1} - p_i)$ 与四分位距 IQR。
     - 若 $1 \le \Delta p_{\text{med}} \le 16$ 且 `IQR ≤ 4` → 标记为 **`NAT4-L`（线性步进）**，预测窗口取 $W = 128\text{--}256$。
     - 若无线性单调性但 $\max(p_i) - \min(p_i) \le 1024$（且 `ip_i` 恒定） → 标记为 **`NAT4-PBA`（端口块分配）**，有效端口空间 $S_{\text{eff}} = \min(1024, \text{块宽估计} \times 2)$。
     - 其余情况 → 标记为 **`NAT4-R`（纯随机）**，有效空间按 $S = 65535$（或确认对端为 Linux 常见临时端口区间 `32768-60999` 时取 $S_{\text{eff}} = 28232$）。
   - **会话表保活探测**：仅在冷启动或更换网络时，按间隔 `30s / 60s / 120s` 被动探测一次空闲映射存活状态（避免频繁发包）。

#### (2) NTP / RTT 时间戳同步（精确协同发包窗）
对称 NAT 打洞成败极度依赖双方在 **同一毫秒级窗口内** 发出探测包，以避免一端包早到被对端防火墙丢弃甚至触发 ICMP 拒收。控制面采用改进型 **Cristian 偏移估计算法**（无需公网 NTP 依赖，直接复用 VPS 控制连接）：
1. 客户端记录发送时间 $t_1$，VPS 收到记录 $t_2$ 并回送 $t_3$，客户端收到记录 $t_4$。
2. 单次往返延迟与时钟偏移估计：
   $$\text{RTT}_k = (t_4 - t_1) - (t_3 - t_2), \qquad \theta_k = \frac{(t_2 - t_1) + (t_3 - t_4)}{2}$$
3. 连续采样 3 次取 $\text{RTT}_k$ 最小的一组作为基准（最小 RTT 样本受排队抖动干扰最低），同步误差通常可收敛至 **$|\delta t| \le 10\text{--}25\text{ ms}$**。
4. 协调器下发联合打洞触发时刻（基于 VPS 统一单调时钟）：
   $$T_{\text{punch}} = t_{\text{vps\_now}} + \max\left(\frac{\text{RTT}_A}{2}, \frac{\text{RTT}_B}{2}\right) + T_{\text{guard}}$$
   其中保护余量 $T_{\text{guard}} = 60\text{--}100\text{ ms}$。两端各自将本地发包时刻折算为 $T_{\text{punch}} - \theta_{\text{self}}$，从而确保首批打洞包几乎同时穿过双端 CGNAT 出口。

#### (3) 多 Socket 生日攻击打洞矩阵数学模型

在双端均为对称型 NAT4 的经典模型中，设：
- 端口搜索空间大小为 $S$（全端口空间 $S = 65535$；Linux 默认临时端口池 `32768–60999` 为 $S_{\text{ephem}} = 28232$；线性步进/PBA 预测窄窗为 $S = W$）。
- Peer A 打开 **$N$** 个独立本地 Socket（在 NAT-A 上建立 $N$ 个独立映射端口），并向 Peer B 候选范围随机（或按步进偏移）发包；
- Peer B 同时打开 **$M$** 个独立本地 Socket（在 NAT-B 上建立 $M$ 个独立映射端口），并以对称方式向 Peer A 发包。

在独立均匀分布近似下，任意一对 `(Socket_A_i, Socket_B_j)` 未能命中同一公网目标端口的概率为 $1 - \frac{1}{S}$，共计 $N \cdot M$ 次独立碰撞检验，因此**至少命中 1 条双向直连五元组的概率**为：
$$P_{\text{hit}} = 1 - \left(1 - \frac{1}{S}\right)^{N \cdot M} \approx 1 - e^{-\frac{N \cdot M}{S}}$$

> **数学严谨性补充（重复映射与目标命中修正）**：
> - 当 Peer A 的 $N$ 个映射端口互不重叠（或由线性步进连续生成）且 Peer B 的 $M$ 个目标猜测**不重复采样**时，真实概率略高于 $1 - e^{-NM/S}$。
> - 若需一次性打通 **$K = 6$** 条并行数据子流，则期望命中数应满足 $\lambda = \frac{N \cdot M}{S}$。由泊松近似 $P(X \ge K) = 1 - \sum_{i=0}^{K-1} e^{-\lambda}\frac{\lambda^i}{i!}$ 可知：
>   - $\lambda = 6$ 时，$P(X \ge 6)$ 仅 `55.43%`；
>   - $\lambda = 10$ 时，$P(X \ge 6) = 93.29\%$；
>   - $\lambda = 12$ 时，$P(X \ge 6) = 97.97\%$；
>   - $\lambda = 16$ 时，$P(X \ge 6) = 99.86\%$。

下表给出经精确计算的不同 NAT4 场景打洞矩阵参数参考：

| NAT4 场景 | 有效空间 $S$ | $N$ | $M$ | 检验对数 $N \cdot M$ | 单次至少 1 条命中概率 $P$ | 备注 / 风险控制 |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **NAT4-R（全端口随机）** | 65,535 | 128 | 128 | 16,384 | 22.12% | 需多轮重试 |
| **NAT4-R（全端口随机）** | 65,535 | 256 | 256 | 65,536 | **63.21%** | 推荐单波次基准（不超家用 CGNAT 配额） |
| **NAT4-R（全端口随机）** | 65,535 | 384 | 384 | 147,456 | **89.46%** | 若 CGNAT 允许 ≥ 512 并发连接 |
| **NAT4-R（全端口随机）** | 65,535 | 512 | 512 | 262,144 | **98.17%** | 高穿透率上限，需分批限速发送防黑洞 |
| **NAT4-R（临时端口段）** | 28,232 | 168 | 168 | 28,224 | **63.20%** | 确认对端为 Linux/标准临时段时适用 |
| **NAT4-R（临时端口段）** | 28,232 | 256 | 256 | 65,536 | **90.19%** | 性价比极高 |
| **NAT4-R（临时端口段）** | 28,232 | 300 | 300 | 90,000 | **95.87%** | 单波次几乎必穿 |
| **NAT4-L / PBA 窄窗** | **256** | 16 | 16 | 256 | **63.21%** | 毫秒级低噪音完成 |
| **NAT4-L / PBA 窄窗** | **256** | 16 | 32 | 512 | **86.47%** | 常规推荐 |
| **NAT4-L / PBA 窄窗** | **256** | 24 | 32 | 768 | **95.02%** | 极低发包开销 |
| **NAT4-L / PBA 窄窗** | **256** | 32 | 32 | 1,024 | **98.17%** | 可在 100ms 内低 PPS 建通 |

**防误伤发包策略（严禁盲目洪泛）**：
- 若直接一次性并发 512 个包，极易触发本端/对端运营商的 PPS 限速器或 DPI 拉黑。正确工程做法是：
  1. **打洞速率平滑**：控制单波次探测发包率 $\le 300\text{--}500\text{ pps}$（例如 $N=256$ 个包均匀铺开在 `500~800 ms` 窗口内，而非 `1 ms` 突发！）。
  2. **“先通 1 条，再裂变 $K$ 条”**：冷启动时只需打通 **1 条主控 P2P 通道**。主控一旦联通，立即通过该 P2P 通道零 VPS 流量地协调剩余 $K-1$ 条活跃流 + $S_{\text{warm}}$ 条预热流（在线性步进/PBA 场景下只需十几毫秒，在随机场景下也可后台低速率 10~50 pps 分批补打，绝不阻塞主串流！）。
  3. **多波次退避**：若第 1 波（`256×256`）未命中，随机冷却 `1.5~2.5 s` 并刷新探针，换用新随机种子重试（最多 3~5 波；3 波 `63.21%` 累计成功率达 $1 - (1-0.6321)^3 = 95.0\%$）。

#### (4) 限制 TTL 的出站探测包（TTL-Limited Outbound Probing）

在执行大矩阵打洞时，**主动发出大量目的端口随机的探测包**若全部抵达对端光猫/路由器/防火墙，会产生严重副作用：
- 对端城域网防火墙/IPS 判定为“端口扫描攻击”并临时拉黑源公网 IP；
- 对端主机/路由器回送大量 **ICMP Type 3 Code 3（Port Unreachable）**，不仅泄露主机信息，还会导致部分 CGNAT 提前销毁映射表项或触发本端入站 ICMP 限速。

**两阶段 TTL 限制探测协议**：
1. **跳数校准（启动时单次执行）**：客户端向 VPS 发送递增 TTL（`1..10`）探测包，确定数据包**刚刚穿过本端 CGNAT 网关**所需的最小跳数 $h_{\text{nat}}$（一般位于第 `2~4` 跳，即 `100.64.0.1` 及其下一跳公网聚合路由器）。
2. **阶段一（低 TTL 静默开洞）**：在 `T_punch` 到来前的 `T_punch - 100ms` 窗口内，先使用 **`TTL = h_nat + 1` 至 `h_nat + 2`** 发送首批随机探测包。
   - **效果**：探测包已完整穿过家用路由器和运营商 CGNAT，**成功创建了本端出站 NAT 状态表项**（同时激活了对本端映射端口的监听）；但在抵达对端城域网防火墙/终端之前，TTL 即衰减归零并被骨干路由器静默丢弃（`ICMP Time Exceeded` 若被回送，对端防火墙全程**零感知**！）。
3. **阶段二（协同正常 TTL 握手）**：在精确协同的 `T_punch` 窗口，恢复 **`TTL = 64`**，仅向双方已约定的紧凑候选端口集合（或线性步进预测窗）发送带 HMAC 校验签名的轻量握手包，收到匹配响应后立即停止其余候选 Socket 探测并释放多余映射（发送速率极低、不污染对端防火墙）。

> **实践边界警告**：部分运营商网络使用 MPLS 隧道（`no-propagate-ttl`）或屏蔽 `ICMP Time Exceeded`，会导致 `h_nat` 测不准。因此算法必须内置**安全回退**：若阶段一测得跳数无响应或连续 2 波低 TTL 开洞失败，则自动跳过低 TTL 预开洞，直接采用低速率（`≤ 200 pps`）`TTL = 64` 矩阵发包，并确保每包携带合法应用层魔数与时间戳。

### 2.3 严格带宽预算量化证明（< 10 KB/s，< 50 MB/月）

> **核心架构铁律**：如果把“每 5 秒一次全量遥测上报”和“日常端口轮换信令”都经过 VPS，按 30 天（`2,592,000 s`）计算将高达 **`225~420 MB/月`**，**直接击穿 50 MB/月预算**！
> 因此必须执行**控制面分层卸载**：
> - **层 A（P2P 零 VPS 流量）**：直连建立后，所有 RTT/丢包/突发遥测、Make-Before-Break 切流信令、日常计划轮换（`T_hop = 90 s ± 18 s`，即 `72~108 s`）和备用池补洞坐标交换**100% 走 P2P 内部控制通道（VPS 流量 = 0 B）**。
> - **层 B（VPS 超低频控制面）**：仅承担冷启动、全链路断裂重打洞、周期性 NAT 步进校准与 ZeroTier 最小认证控制帧，且控制长连接采用 **TCP + Noise_IK**（充分利用 CGNAT TCP `ESTABLISHED` 300~3600s 超时远长于 UDP 的优势，将保活周期拉长至 `120~180 s`！）。

以下按 **IPv4 字节账本**（含 IP 头 `20B` + TCP 头 `20B` + RFC 7323 时间戳 `12B` = `52B` 传输头，或 UDP `28B`；含双向流量之和，计费月 = 30 天 = `2,592,000 s`）给出严格核算：

| 流量分项 | 单次报文开销估算（双端合计） | 触发频率 / 使用假设 | 月均速率 (B/s) | 月度流量 (十进制 MB) |
| :--- | :--- | :--- | :---: | :---: |
| **1. VPS 长连接保活（TCP+TS+Noise）** | 每端：`76B`(ping) + `76B`(pong) + `52B`(纯ACK) = `204B`；双端 `408B` | 24×7 在线，每 **`120 s`** 1 次 | `3.40 B/s` | **8.81 MB** |
| **2. ZeroTier Moon 控制帧（禁用数据中转）** | 每端：`126B`(req) + `126B`(resp) = `252B`（含 IP+UDP+ZT 头）；双端 `504B` | 24×7 在线，保守按每 **`60 s`** 1 次 | `8.40 B/s` | **21.77 MB** |
| **3. NAT 双探针与步进校准** | 每端：5 对 × 2 探针 × `160B` = `1,600B`；双端 `3,200B` | 每天 **`24`** 次（覆盖 4h 活跃每 10 分钟 1 次） | `0.89 B/s` | **2.30 MB** |
| **4. VPS 协助冷启动/重打洞协商** | 每端：`1,024B`（紧凑二进制种子/候选 + 同步）；双端 `2,048B` | 每天 **`50`** 次（极端频繁全链断线重连场景） | `1.19 B/s` | **3.07 MB** |
| **5. 稀疏健康摘要（仅活跃时段兜底）** | 双端 `408B`（TCP+TS+Noise） | 活跃 4h/天，每 **`120 s`** 1 次 | `0.57 B/s` | **1.47 MB** |
| **合计（保守基线：含常驻 ZT Moon 60s）** | — | — | **`14.44 B/s`** | **37.43 MB（35.70 MiB）** |
| **合计（优化基线：ZT Moon 120s + TCP 180s + 探测 9 次/天）** | — | — | **`8.55 B/s`** | **22.17 MB（21.14 MiB）** |
| **合计（Tier 2 纯自建信令，无常驻 Moon）** | — | — | **`6.04 B/s`** | **15.66 MB（14.93 MiB）** |

**瞬时峰值速率核算（验证 < 10 KB/s）**：
- 最恶劣 1 秒突发（双端**同时**冷启动 + NAT 双探针 `3,200 B` + 打洞协商 `2,048 B` + ZeroTier 加入/证书拉取 `2,000 B`）：
  $$\text{Peak}_{\text{1s}} = 3{,}200 + 2{,}048 + 2{,}000 = 7{,}248\text{ B/s} = 7.08\text{ KiB/s}\ (7.25\text{ kB/s})$$
- 叠加 1.25× 重传/TLS 记录层安全冗余：
  $$\text{Peak}_{\text{1s,margin}} = 9{,}060\text{ B/s} = 8.85\text{ KiB/s}\ (9.06\text{ kB/s}) < 10\text{ KB/s}$$
- **硬闸门保障**：VPS 侧协调器与 `tc`/防火墙对控制面端口强制施加 **`8 KB/s` 持续速率、`10 KB` 突发桶深** 的令牌桶整形。即便客户端出现逻辑 bug 狂发信令，也绝对无法突破 `< 10 KB/s`。

*(附注：50 MB/月对应的 24×7 平均速率上限为 $50\times 10^6 / 2{,}592{,}000 = 19.29\text{ B/s}$。上表三套配置均留有 25%~68% 的充裕余量。若某云厂商以双向计量且含以太网帧头 +14B，增幅约 10%~15%，保守基线仍约 `42 MB/月 < 50 MB/月`。)*

---

## 3. TCP 同时打开（Simultaneous TCP Open）与 FakeTCP 在 NAT4 下的打洞机制

当跨网 UDP 遭遇极低限速阈值（例如晚高峰单五元组 UDP > 3~5 Mbps 即被丢包或拉黑）或双端 CGNAT 对 UDP 过滤极严时，TCP 伪装与 TCP 状态表穿透成为重要备选通道。

### 3.1 真实 TCP 同时打开（Simultaneous TCP Open, RFC 9293）

不同于常规 C/S 架构的“客户端 `SYN` → 服务端 `LISTEN` 回 `SYN+ACK`”，**TCP 同时打开**允许两个均无公网监听端口的 NAT4 终端建立真实的 TCP 状态表项：

```mermaid
sequenceDiagram
    participant A as Peer A (NAT4-A)
    participant NATA as CGNAT-A
    participant NATB as CGNAT-B
    participant B as Peer B (NAT4-B)

    Note over A,B: 控制面已通过 T_punch 对齐发包时刻
    A->>NATA: SYN (seq=ISN_A)
    B->>NATB: SYN (seq=ISN_B)
    Note over NATA: 创建出站 SYN_SENT 表项
    Note over NATB: 创建出站 SYN_SENT 表项
    NATA->>NATB: SYN (seq=ISN_A)
    NATB->>NATA: SYN (seq=ISN_B)
    Note over A,B: 双方在 SYN_SENT 状态收到对方 SYN<br/>RFC 9293: 转移至 SYN_RCVD 并回 SYN+ACK
    A->>B: SYN+ACK (seq=ISN_A, ack=ISN_B+1)
    B->>A: SYN+ACK (seq=ISN_B, ack=ISN_A+1)
    Note over NATA,NATB: 双方 NAT 与 SPI 防火墙均进入 TCP ESTABLISHED!<br/>(超时从 UDP 30s 跃升至 300~3600s)
```

- **核心价值**：
  1. 完全合法的 RFC 9293 三向/四向同时握手，**100% 穿透严格有状态 CGNAT 与运营商 SPI 防火墙**。
  2. 一旦进入 `ESTABLISHED`，NAT 表项存活时间极长，且大多数中国运营商城域网对已建立 TCP 五元组的 QoS 优先级明显高于陌生 UDP 流量。
- **关键局限（为何不能直接用真实内核 TCP 传串流？）**：
  - 真实内核 TCP 存在 **拥塞控制退避** 与 **队头阻塞（HoL Blocking）**：在 5%~30% 丢包下，单次重传立即引入 **+100% RTT 甚至 RTO 级冻结**，必然击穿 `≤ 125% 物理 RTT` 与 `≥ 50 Mbps` 目标（详证见 `03-flow-control-fec-and-streaming.md`）。
- **正确工程用法——Hybrid Handshake-to-FakeTCP（真实握手接管模式）**：
  1. 用 **真实 Simultaneous TCP Open**（或用户态精确模拟完整 `SYN` ↔ `SYN+ACK` ↔ `ACK` 的握手阶段）把双端 CGNAT 的 TCP 状态表推入 `ESTABLISHED`；
  2. 握手完成后，将 **精确的五元组、双方最终 `seq`/`ack`、MSS/Window/TSval** 移交给用户态 FakeTCP 数据引擎（后续仅以 FakeTCP 形态承载无重传/无 HoL 的 UDP 载荷与流式 FEC 帧，但**严格单调推进 `seq` 字段**）。

### 3.2 裸套接字 FakeTCP 在严格有状态 CGNAT / SPI 防火墙下的四大陷阱

直接照搬早期公网服务器版 FakeTCP（如默认参数的 `udp2raw`）到双端 NAT4 场景会踩中以下致命陷阱：

| 陷阱类型 | 运营商 CGNAT / SPI 行为 | 直接后果 | 工程规避手段 |
| :--- | :--- | :--- | :--- |
| **1. 无前置 SYN 盲发 `PSH+ACK`** | 严格 SPI / `nf_conntrack_tcp_loose=0` 丢弃无握手记录的孤立 `ACK` | 首包即死，100% 丢弃 (`INVALID`) | 必须先执行真实 Simultaneous Open 或完整三步/四步 FakeTCP 握手 |
| **2. 静态/不推进 `seq`/`ack` 窗口失配** | CGNAT 严格校验 RFC 5961 序列号滑动窗口（`SEG.SEQ ∈ [RCV.NXT, RCV.NXT+RCV.WND)`） | 运行几秒后超过窗口即静默丢包或被注入 `RST` | 数据面**按真实载荷字节长度递增 `seq`**，并周期性（每 10~30ms 或按需）附带最新 `ack` 回显推进窗口（允许窗口公告值较大如 `wscale=7/8`） |
| **3. 乱序与无重传导致 DPI/状态异常** | 部分城域网 DPI/IDS 识别“高频单向发包、永远不重传、无 TLS/HTTP 头”的畸形 TCP 流 | 被中间盒子主动注入伪造 `RST` 断流 | ① 控制面协同混淆载荷头部/长度（见 §02）；② 客户端对疑似中间人伪造的异常 `RST`（异常 TTL/window/seq）做校验过滤与丢弃；③ 多五元组均摊并配合 `T_hop = 90 s ± 18 s`（FakeTCP `180 s ± 36 s`，允许 `180~300 s`）计划轮换 |
| **4. 缺少 `TCP Timestamps` / `SACK` 或 MSS 畸形** | 现代 Linux/BSD TCP 流通常带 `MSS`、`WScale`、`SACK-Permitted`、`TSval/TSecr` 选项 | 裸 TCP 20B 头特征过于显眼，且缺乏 `WScale` 会导致 CGNAT 窗口卡死在 64KB | 在握手阶段完整协商 `MSS`（对齐 §02 字节预算）、`WScale=8`、`SACK-Permitted`；数据面可按需保留 12B Timestamp 选项 |

### 3.3 Linux 与 Windows 下内核 RST 抑制的差异与可行方案

使用 FakeTCP 时，**最大本机障碍**是：操作系统内核 TCP 协议栈并不知道用户态正在伪造/接管该 TCP 五元组；每当收到对端发来的 FakeTCP `SYN+ACK` 或 `PSH+ACK` 数据包时，本机内核会认为“该端口未监听/连接不存在”，**自动立即向对端回发 `TCP RST`**，瞬间摧毁两端 CGNAT 刚刚辛苦建立的 TCP 状态表！

Linux 与 Windows 的底层网络栈权限模型存在**本质差异**，必须分别设计无含糊的落地方案：

#### (1) Linux / OpenWrt 方案（成熟、零额外驱动、最高性能）

Linux 提供三种工程级方案，推荐按部署环境选择：

| 方案 | 实现机制 | 性能与可靠性 | 部署注意事项 |
| :--- | :--- | :--- | :--- |
| **方案 L1：`iptables`/`nftables` + `SOCK_RAW`（Tier 1 快捷）** | 用 `iptables`/`nftables` 在 `OUTPUT` 链丢弃匹配 FakeTCP 源端口与目标的内核 `RST`；配合 `raw` 表 `NOTRACK` 防止本机 `conntrack` 表干扰 | 可稳定承载 50~150 Mbps（如 `udp2raw` 风格） | ① 规则**必须精准限定端口/IP/fwmark**，严禁全局丢 RST；② 必须提前用占位 Socket（绑定但不收发）避免内核把同源端口分配给其他进程 |
| **方案 L2：`TUN` + 端口隔离转发（`phantun` 风格）** | 经 `tun` 设备进出用户态，配合 `SNAT/DNAT` 或策略路由将指定流重定向，内核不直接暴露该五元组给本地 TCP 栈 | 稳定，易于与 ZeroTier 接口解耦 | 需注意关闭对应物理网卡不必要的 GRO/LRO/TSO 卸载，防止超大合并包破坏 MTU |
| **方案 L3：eBPF `TC`/`XDP` 旁路接管（Tier 2 终极推荐）** | 在 NIC `tc ingress`/`XDP` 钩子直接截获匹配的 FakeTCP 报文并送入 `AF_XDP` 或用户态 ringbuf，**在进入内核 TCP 协议栈之前就被剥离**；发送侧直接构造二/三层帧发出 | **零内核 `RST` 产生、零 `conntrack` 开销、接近线速低延迟（µs 级）** | 需要 Linux Kernel ≥ 5.10（推荐 ≥ 5.15/6.x），需管理好网卡硬件校验和与 VLAN/PPPoE 偏移 |

Linux 精准 RST 抑制示例（**`nftables` 推荐写法，与 `configs/` 保持一致思路**）：
```nft
table inet hysterianet {
    chain out_rst_drop {
        type filter hook output priority filter; policy accept;
        # 仅丢弃 FakeTCP 专用端口段产生的内核 RST，严禁影响系统正常 SSH/HTTPS！
        tcp sport 41000-41999 tcp flags & (rst) == rst counter drop
    }
}
table ip hysterianet_raw {
    chain prerouting_notrack {
        type filter hook prerouting priority raw; policy accept;
        tcp dport 41000-41999 notrack
    }
    chain output_notrack {
        type filter hook output priority raw; policy accept;
        tcp sport 41000-41999 notrack
    }
}
```
> **重要补充**：如果同时使用 `NOTRACK` 与有状态防火墙（如 OpenWrt `fw4` 的 `ct state established,related accept`），务必确保在 `input` 链对 FakeTCP 专用端口段 `41000-41999` 显式放行（否则包会因 `UNTRACKED` 状态被默认防火墙丢弃！）。若采用**方案 L3（XDP 提前截获）**，数据包根本不进入 `nftables`/`conntrack`，无此副作用。

#### (2) Windows 方案（关键硬限制与三大现实路径）

> [!CAUTION]
> **Windows 硬限制（绝对不可忽略）**：自 Windows XP SP2 / Vista 起，Winsock **全面禁止**普通乃至管理员权限进程通过 `SOCK_RAW` + `IPPROTO_TCP`（及 `IP_HDRINCL` 伪造源 IP/TCP 段）直接发送任意 TCP 报文，调用会失败（`WSAEACCES`）或被内核静默丢弃。**因此 Linux 上直接用 `SOCK_RAW` 的 FakeTCP 方案在 Windows 本机完全不可行！**

针对 Windows 串流主机（Sunshine）或客户端（Moonlight），仅存在以下 3 种真实可行的架构路径：

| 方案 | 实现机制 | 优缺点与真实风险 | 推荐等级 |
| :--- | :--- | :--- | :---: |
| **方案 W1：网关卸载（强烈推荐）** | Windows PC 保持 **100% 原生干净网络栈**（仅跑 ZeroTier 或标准内网直连），将全部 FakeTCP、RST 抑制、NAT4 打洞与多五元组分流下沉至前级 **Linux / OpenWrt 软路由或旁路由迷你主机** | ✅ 零驱动签名问题；<br/>✅ **零反作弊冲突**；<br/>✅ 支持完整 eBPF/nftables + `fq`/`CAKE` Pacing；<br/>缺点：需一台百元级 Linux/OpenWrt 设备 | **★★★★★ 首选** |
| **方案 W2：本机 `WinDivert`（基于 WFP 内核驱动）** | 借助已签名的 `WinDivert64.sys`（底层调用 **Windows Filtering Platform Callout Driver**）拦截进/出站 TCP 包：将入站 FakeTCP 帧移交用户态并**阻止进入 Windows 原生 TCP/IP 栈**，同时直接丢弃针对专用端口段的出站内核 `RST` | ✅ 可单机无路由运行（如出差笔记本场景）；<br/>⚠️ 需管理员权限与有效驱动签名；<br/>⚠️ **游戏主机高危警告**：部分内核级反作弊系统（如 Riot Vanguard、EAC、BattlEye）与杀毒软件可能拦截或误报 `WinDivert64.sys`！ | **★★★☆ 移动端备选** |
| **方案 W3：纯用户态真实 UDP 多端口跳变** | 在 Windows 上**放弃 FakeTCP**，仅运行纯 UDP 多五元组分流 + 端口跳变 + 混淆 + 流式 FEC（无需任何内核驱动或 RST 抑制） | ✅ 完全免驱动、零反作弊冲突；<br/>⚠️ 面对极端封杀 UDP 的运营商网络时穿透/抗限速能力弱于 FakeTCP | **★★★★ 单机免驱备选** |

Windows `WinDivert`（方案 W2）精准过滤表达式规范示例（**严禁全局匹配 `tcp.Rst`**）：
```text
# 句柄 1（抑制内核出站 RST，绑定专用本地端口段 41000-41999）：
outbound and ip and tcp and tcp.Rst and (tcp.SrcPort >= 41000 and tcp.SrcPort <= 41999)

# 句柄 2（截获入站 FakeTCP 帧供用户态解封装，不重注入即阻止 Windows 内核看到它）：
inbound and ip and tcp and (tcp.DstPort >= 41000 and tcp.DstPort <= 41999)
```
*(注：句柄 2 截获后如发现源 IP 不在当前已协商对端白名单内，必须原地 re-inject 或记录安全过滤，避免误伤本机偶然落在同端口段的正常连接；因此 Windows 端最好同步使用 `netsh int ipv4 set dynamicport tcp start=49152 num=16384` 将系统动态端口与 FakeTCP 专用段 `41000-41999` 物理隔离！)*

---

## 4. 预热备用 Socket 池与 Make-Before-Break 重打洞协议

中国跨网晚高峰常见的劣化并非持续缓慢下降，而是 **ISP 单五元组突然黑洞（瞬间 100% 丢包持续 30~300 s）或断崖式令牌桶限速**。如果等到流断了再去重新向 VPS 申请步进探测和矩阵打洞，串流必然冻结数秒，彻底违背体验目标。

### 4.1 双层 Socket 池架构

每个 P2P 隧道在任意时刻维护两层并发五元组池（支持 UDP 或 FakeTCP 混合）：
- **活跃工作池（Active Pool）**：$K = 6$ 条（动态弹性 $K = 4\text{--}8$，与 `02-anti-qos-and-transport.md` 严格对齐），实时承载 50~80 Mbps（含 FEC 与封装开销）的串流条带化流量。
- **预热备用池（Warm Standby Pool）**：默认 $S_{\text{warm}} = 2$ 条（统一区间 `2~3` 条），**已经完成双端 NAT4 打洞并进入双向可达状态**，平时仅维持极低频保活探测（UDP 每 `15~20 s`、FakeTCP 每 `45~60 s` 发 1 个带序号微探测包，**占用带宽 < 100 B/s 且全部走 P2P 直连，VPS 流量 = 0 B！**）。
- **冷却隔离池（Cooldown Quarantine Pool）**：曾触发硬黑洞/骤降或刚退役的五元组，禁止在 **`240 s`（区间 `180~300 s`）** 内重新加入工作池或备用池，且**冷却期间彻底停发保活包**（防止 CGNAT/DPI 状态表续期），以充分熬过运营商五元组限速冷却期。

### 4.2 切流触发判据（量化防震荡）

| 触发类别 | 精确量化判定阈值 | 响应动作 | 目的 |
| :--- | :--- | :--- | :--- |
| **硬黑洞（Hard Blackhole）** | 单子流连续 **`300 ms`** 或连续 **`20` 个带序号包** 零确认，且其他活跃子流 ≥ 2 条正常 | **立即**将该子流权重置 `0`，触发 Make-Before-Break 提升 1 条 `WARM` 子流 | 防止单五元组断流拖垮整体 FEC 冗余与造成卡顿 |
| **软骤降（Soft Degradation）** | `500 ms` 滑窗内单子流丢包率 **$> 30\%$**（或较基线抬升 $> 15\%$），或单子流 RTT **$> 1.5 \times \text{RTT}_{\text{base}}$** 且连续命中 ≥ 2 个窗口（`~600 ms`） | 先降低该子流调度权重（见 `03`），同步发起 Make-Before-Break 预热替换 | 提前避开 ISP 限速劣化，杜绝雪崩 |
| **计划轮换（Proactive Rotation）** | 子流存活达 **`T_hop = 90 s ± 18 s`**（FakeTCP 下 `180 s ± 36 s`，允许 `180~300 s`，错峰 `15 s`、每次仅换 1 条，防全部 $K$ 条同时切换）或单流累计达 **`B_hop = 150 MB`** | 无痛执行 Make-Before-Break 轮换，老子流平滑排空后退入冷却池（停发保活） | 在触及 ISP 流量/时长阈值前主动换五元组 |

*(全局保护：若同时有 $\ge K - 1$ 条活跃子流出现硬黑洞，则判定为**全局链路中断 / CGNAT IP 重置**而非单五元组限速，不再盲目消耗备用池，立即上报告警并经 VPS 触发新一轮步进探测与矩阵打洞。)*

### 4.3 Make-Before-Break 状态机与零冻结时序（切换延迟 < 1 RTT）

```mermaid
stateDiagram-v2
    [*] --> ACTIVE: 初始打洞成功
    ACTIVE --> PREPARE_PROMOTE: 命中硬黑洞 / 软骤降 / 计划轮换
    PREPARE_PROMOTE --> DUAL_SEND_OVERLAP: 0.5 RTT 收到 SWITCH_ACK (验证 WARM 可达)
    DUAL_SEND_OVERLAP --> DRAIN_OLD: 过渡窗 (1×RTT 或 20~50ms) 结束, 权重 0→1 切换完成
    DRAIN_OLD --> COOLDOWN: 老流排空并停止发包 (隔离 180~300s)
    COOLDOWN --> REPLENISH_ASYNC: 后台异步经 P2P 控制信道补打新 WARM 流
    REPLENISH_ASYNC --> [*]
```

**为什么能做到切换延迟 < 1 RTT 且串流零冻结？**
1. **省去打洞等待**：被提升的 `WARM` 子流**早已完成 NAT 映射、握手机制与 RTT 测量**；触发瞬间无需联系 VPS，直接发 1 个 `SWITCH_PREPARE(old_id, new_id, generation)` 控制帧。
2. **双发重叠与序列号去重（Dual-Send Overlap）**：在 `PREPARE_PROMOTE` 确认后约 `1 × RTT`（下限 `20 ms`，上限 `50 ms`）的短暂过渡窗内，调度器平滑将新包迁往 `new_id`；对于关键控制帧与正在排空的最后一批数据帧（尤其是 I 帧切片），短暂开启冗余重叠并由接收端按统一 `(stream_seq)` 去重，实现 **0 丢帧切换**。
3. **异步补池（零阻塞）**：老子流退入 `COOLDOWN` 后，后台线程在空闲时间通过**现有健康的 P2P 主控通道**协调打洞补入 1 条新的 `WARM` 子流，全程**消耗 0 B VPS 流量**。

**诚实边界说明（极端场景）**：
- 若遇到**双端某侧光猫重拨 / 运营商整体公网 IP 变更 / CGNAT 实例主备倒换**，导致**全部活跃流 + 全部备用池同时失效**，则 Make-Before-Break 失效，必须回退到 VPS 控制面重新执行探针校准 + 矩阵打洞。此极端场景下会产生 **`0.8~3.0 s`** 的短时中断（随机 NAT4 且需多波次时可达 `3~6 s`），但**仍严格遵守零 VPS 数据中转约束，绝不切换至 VPS 代理流量**。

---

## 5. ZeroTier 精确集成方式与“零 VPS 数据中转”硬约束

### 5.1 真实有效的 `local.conf` 配置规范

ZeroTier One 的 `local.conf`（Linux: `/var/lib/zerotier-one/local.conf`，Windows: `C:\ProgramData\ZeroTier\One\local.conf`）为严格 JSON 格式（**不支持注释与尾逗号**）。以下所有键名均严格对应 ZeroTier One 官方 JSON Schema（最终仓库落地模板见 `configs/zerotier-local.conf`）：

```json
{
  "settings": {
    "primaryPort": 9993,
    "secondaryPort": 29993,
    "allowSecondaryPort": false,
    "portMappingEnabled": false,
    "allowTcpFallbackRelay": false,
    "interfacePrefixBlacklist": [
      "docker",
      "veth",
      "virbr",
      "br-",
      "wg",
      "eth0",
      "enp"
    ],
    "defaultBondingPolicy": "active-backup",
    "policies": {
      "hysteria-single-tunnel": {
        "basePolicy": "active-backup",
        "failoverInterval": 500
      }
    }
  },
  "physical": {
    "10.240.0.0/24": {
      "mtu": 1360
    },
    "0.0.0.0/0": {
      "blacklist": true
    }
  },
  "virtual": {
    "a1b2c3d4e5": {
      "try": [
        "10.240.0.2/9993"
      ]
    }
  }
}
```

> **⚠️ 部署前必须核对的关键陷阱与语义说明**：
> 1. **`virtual.<10-hex-node-id>.try` 格式**：必须为 `"IP/port"`（**斜杠 `/` 分隔**，而非冒号 `:`！），这是 ZeroTier One `local.conf` 官方规范格式。
> 2. **控制平面与数据平面隔离提示（极其重要！）**：上面的示例将 `0.0.0.0/0` 置为 `blacklist: true` 仅适用于 **“完全离线自建 Planet/Controller 经由 `10.240.0.0/24` 隧道内层互联”** 的严格隔离模式！**如果你仍需要 ZeroTier 访问公网 VPS Moon 或官方 Planet 获取网络授权，切勿直接对 `0.0.0.0/0` 设 `blacklist: true` 否则会导致节点彻底无法连接控制器！**
>    - **正确做法（推荐）**：不要盲目拉黑 `0.0.0.0/0`，而是：
>      - 精确对**串流对端的公网段/非隧道段**或不需要的物理接口做隔离，仅在 `virtual.<peer_id>.try` 写入内层 `HysteriaNet` 隧道入口地址（如 `"10.240.0.2/9993"` 或 `"127.0.0.1/19993"`）；
>      - 同时将 `10.240.0.0/24`（即 HysteriaNet 本地隧道专网段）显式设置 `mtu: 1360`（注意：`local.conf` 的 `physical.<cidr>.mtu` 指**外层 UDP 最大载荷**，与 `zt0` 虚拟网卡 MTU **`1280 B`** 配合恰好可容纳 ZeroTier VL1 封装头且全链路在 PPPoE `1492 B` 下零 IP 分片！）；
>      - **安全铁律：严禁启用 `trustedPathId`！** ZeroTier 的 `trustedPathId` 会**彻底关闭该物理路径上的 VL1 Salsa20/Poly1305 加密与认证**；鉴于 HysteriaNet 数据面仅做前 48 B 头部流掩码（见 `02-anti-qos-and-transport.md` §5.2）而不对载荷二次加密，启用 `trustedPathId` 将导致串流载荷**明文裸奔于公网**！
>      - 将 `interfacePrefixBlacklist` 按实际宿主机网卡名精准配置（**仅屏蔽不需要 ZeroTier 绑定的 Docker/虚拟机/其他 VPN 网卡及公网 WAN 口**；**切勿无条件填入 `"ppp"`**，否则会阻断 PPPoE WAN（如 `pppoe-wan`）访问 Moon/Planet，**也切勿无条件填入 `"tun"`**，否则若 HysteriaNet 使用 `tun0` 承载 `10.240.0.0/24` 将直接阻断隧道！若 ZeroTier 需访问公网 Moon 完成认证，则保留能访问 Moon 的出口但配合下文 5.2 的 VPS 物理限速硬闸门！）。
> 3. **为何外层已做多五元组分流时，ZeroTier 层不应启用 `balance-rr` / `balance-aware`？**：若上层 ZeroTier 与下层 `HysteriaNet` 同时做多路径条带化与负载均衡，会产生**双层路径状态冲突与剧烈乱序**。当采用 `HysteriaNet` 单一虚拟入口承载 ZeroTier 流量时，ZeroTier 保持单路径直连本地隧道入口即可；关于 ZeroTier 原生各类 bonding 策略（`balance-rr`/`balance-aware`/`active-backup`/`broadcast`）的详尽评估见 `02-anti-qos-and-transport.md`。
> 4. **验证加载**：重启 ZeroTier One 服务后，务必执行 `zerotier-cli info -j` 与 `zerotier-cli peers` 确认路径指向预期本地隧道地址且无语法错误导致整份 `local.conf` 被静默忽略。

### 5.2 彻底杜绝直连劣化时回退到 Moon / Planet 中转（五道纵深防御锁）

> [!WARNING]
> **致命认知误区**：设置 `"allowTcpFallbackRelay": false` **仅仅禁用了 TCP 443 回退中转**！它**完全不能阻止** ZeroTier 在 UDP 直连 path 短暂超时/丢包时，自动把所有 VL1 数据帧（`VERB_FRAME` / `VERB_EXT_FRAME`）**通过 UDP 9993 塞给你的自建 Moon 或官方 Planet 进行中转**！

为实现 **100% 物理级零 VPS 数据面中转保证**，必须同时启用以下五道纵深防御锁：

1. **锁 1 — 客户端禁用 TCP Relay + 锚定隧道路径（配置层）**：
   - `local.conf` 强制设置 `"allowTcpFallbackRelay": false` 且 `"portMappingEnabled": false`（避免无控 UPnP 映射绕过策略）；
   - 将对端 `virtual.<peer_id>.try` 指向 `HysteriaNet` 本地隧道口（如 `10.240.0.2/9993`），使 ZeroTier 仅经本地加密加速隧道通信。
2. **锁 2 — 客户端网关出口阻断“直连串流对端绕行”与官方 Planet 大流转发（防火墙层）**：
   - 在本端路由/网关 `nftables` 中，对目的为 **ZeroTier 已知官方 Planet IP:9993** 或 **VPS Moon IP:9993** 的出站流量实施**包率与带宽令牌桶限制**（例如仅允许 `8 KB/s`，burst `12 KB`）。这样网络认证、`WHOIS`、`HELLO` 仍能正常完成，而任何试图经 Planet/Moon 中转的 50 Mbps 串流都会在**离开本机前就被瞬间拦截**。
3. **锁 3 — VPS 端 Moon 物理硬限速闸门（最可靠的硬兜底！）**：
   - 在公网 VPS 上对 Moon 监听端口（UDP `9993`）和自建信令端口施加 **Linux `tc` + `nftables` 双向硬限速**：
     - 控制面总速率上限：**`8 KB/s`**（burst `10 KB`），超出直接 `DROP`；
     - 严禁在 VPS 上部署 `pylon` 或任何 TCP fallback relay 进程；
     - **包长分级放行策略（替代粗暴一刀切 DROP 大包）**：注意部分包含复杂网络规则/证书的 ZeroTier 控制包可能达到 `500~1200 B`，因此不能简单写 `length > 300 drop`（否则可能阻断新节点入网配置下发）。最佳策略是：**小包（`< 256 B`）按 `4 KB/s` 令牌桶放行；大包（`≥ 256 B`）仅共享 `4 KB/s` 极低速令牌桶**——既保障证书与配置正常同步，又物理上彻底断绝 50 Mbps 数据帧（持续 `1200~1400 B` 大包）借道 VPS 的可能！
4. **锁 4 — Fail-Closed（故障闭锁）而非 Fail-Open**：
   - 当全部直连五元组临时中断时，`HysteriaNet` 守护进程**严格丢弃或短暂缓冲（≤ 30 ms，超期即丢防止缓冲膨胀）**待发包，绝不修改系统路由将串流导流向公网 VPS 网卡。短时断流只触发画面轻微马赛克/跳帧（配合 `03` 的 FEC 与 Intra-Refresh 极速恢复），绝不烧爆 VPS 账单。
5. **锁 5 — VPS 流量计量与自动熔断告警（运维兜底）**：
   - VPS 上启用 `nftables` 字节计数器或 `vnstat`，配合定时脚本每 1 分钟采样：若 **10 秒均速 > 10 KB/s** 或 **单日累计 > 1.6 MB**（按 30 天折算 `48 MB/月 < 50 MB/月` 硬红线；保守基线均值 `1.25 MB/日`），立即发送告警并自动收紧防火墙规则仅放行 SSH 维护端口，确保最坏情况月度账单仍锁定在安全红线内。

---

## 6. 本模块核心参数与对外接口汇总（供 `00`/`02`/`03` 对齐）

| 参数 / 接口 | 推荐值 / 规格 | 对齐与约束说明 |
| :--- | :--- | :--- |
| **控制面协议与端口** | TCP + `Noise_IK`（可选 WSS），双探针端口 | 保活周期 `120 s`（优化 `180 s`）；严格硬限速 `8 KB/s` |
| **VPS 月流量预算** | **22.17 ~ 37.43 MB/月**（Tier 2 无常驻 Moon：`15.66 MB/月`） | 严格 `< 50 MB/月`；**全部常规遥测与切流信令走 P2P** |
| **VPS 瞬时突发峰值** | `7.08 KiB/s`（含 1.25× 冗余 `8.85 KiB/s`） | 严格 `< 10 KB/s` |
| **NAT4 探测矩阵** | `NAT4-L/PBA`: `16×32 ~ 32×32`；`NAT4-R`: `256×256`（≤ 500 pps） | 先通 1 条主控流，再经 P2P 裂变补足其余子流 |
| **TTL 预探测** | `TTL = h_nat + 1 ~ h_nat + 2`（阶段一静默开洞）→ `TTL = 64` | 若 MPLS 隐藏跳数自动回退低速 `TTL=64` |
| **Socket 池规模** | 活跃 $K = 6$（区间 `4~8`）+ 预热备用默认 $S_{\text{warm}} = 2$（统一区间 `2~3`） | 与 `02` 子流数完全统一；冷却隔离 `240 s`（`180~300 s`，停发保活） |
| **切流触发与目标延迟** | 硬黑洞 `300 ms / 20 包`；软骤降 `>30% 丢包 / >1.5×RTT`；轮换 `90 s ± 18 s`（FakeTCP `180 s ± 36 s`，允许 `180~300 s`）或 `150 MB` | **Make-Before-Break < 1 RTT**（双发过渡 `20~50 ms`，错峰 `15 s`） |
| **Windows FakeTCP 策略** | **首选 Linux/OpenWrt 网关卸载**；次选 WinDivert（警惕反作弊）；免驱选纯 UDP 跳变 | 严禁假设 Windows 支持 `SOCK_RAW` FakeTCP |
| **ZeroTier 隔离接口** | `allowTcpFallbackRelay: false`；`virtual.<id>.try: ["IP/port"]`；`physical.<cidr>.mtu: 1360`（**严禁启用 `trustedPathId`**） | 必须保留 VL1 加密，并配合 VPS 端包长分级令牌桶实现硬零中转 |
| **目标 MTU 衔接** | `zt0` 虚拟网卡锁死 **`1280 B`**；`physical.<cidr>.mtu` = `1360 B`（UDP 载荷上限） | 精确逐层字节预算以 `02-anti-qos-and-transport.md` 为准 |
