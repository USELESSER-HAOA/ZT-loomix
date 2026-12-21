# ZeroTier One `1.16.2+hysterianet` 原生补丁与私有 `planet` 自动发现验收报告

## 1. 目标与核心成果

为消除终端用户手动执行长命令行（如 `hysteria_bridge`）的使用负担，本阶段直接基于上游 **ZeroTierOne `1.16.2`** 源码进行最小侵入式补丁，将 HysteriaNet 抗跨网 NAT4 UDP 阻断与流控优化原生内置到 ZeroTier 守护进程中，仅构建 **`x86_64`** 架构双平台产物（无 Rust/`zeroidc` 依赖，纯 C/C++17 原生编译），并通过解析私有 **`planet`** 文件动态发现信令服务器地址（源码与二进制内零硬编码 VPS IP、零硬编码凭据）。

### 交付产物清单

| 产物 | 路径 | 大小 | 架构 / 链接信息 | SHA-256 | 版本输出 |
| --- | --- | ---: | --- | --- | --- |
| **Linux x86_64 二进制** | `dist/linux-x86_64/zerotier-one` | `3,369,456 B` | ELF 64-bit LSB pie executable, x86-64（仅标准系统库：`libstdc++`, `libm`, `libgcc_s`, `libc`） | `315cf01ca2ef76924ea49d83fc9ade1031421048941a50b274c4e0b7b55324ec` | `1.16.2+hysterianet` |
| **Windows x86_64 二进制** | `dist/windows-x86_64/zerotier-one_x64.exe` | `2,781,184 B` | PE32+ executable (`Machine=0x8664`, `OptionalMagic=0x020b`, 7 sections) | `a8caff13f1bfef10e11c4a450c07317c2498dca02b02c1c9c99bba9b209af20b` | `1.16.2+hysterianet` |
| **可复现源码补丁** | `patches/zerotier-1.16.2-hysterianet.patch` | `157,987 B` | UTF-8 `git diff`（相对上游 tag `1.16.2`） | — | — |
| **Windows 构建脚本** | `scripts/build_zt_windows.ps1` | — | VS 18 Professional `MSBuild.exe` (`/p:PlatformToolset=v145`, SDK `10.0.26100.0`) | — | — |
| **Linux 构建脚本** | `scripts/build_zt_linux.py` | — | 远端 `gcc/g++ 13.3.0`, `ZT_DISABLE_SSO=1 ZT_NONFREE=0` | — | — |
| **可选配置示例** | `configs/local.conf.hysteria.example` | — | 零配置默认启用，仅在需覆盖参数/关闭时使用 | — | — |
| **跨平台实测脚本** | `scripts/run_p7_cross_os_smoke.py` | — | Windows ↔ Linux 隔离跨端联调 | — | — |

> 说明：补丁版在 `GET /status` JSON 中**保留** `"version": "1.16.2"` 以保证官方 `zerotier_desktop_ui.exe` 与脚本 100% 兼容，同时新增 `"hysteriaVersion": "hysterianet-1.0"`、`"hysteria": { ... }` 字段以及独立查询接口 `GET /hysteria`。

---

## 2. 架构设计与最小上游补丁

### 2.1 新增自包含模块 `third_party/ZeroTierOne/ext/hysterianet/`
- `hysteria_fec_pacer.{h,c}`：移植并适配 MSVC（`Interlocked*` + `<intrin.h>` + `winmm.lib`，无 C11 `<stdatomic.h>` 依赖）与 GCC/Clang（运行时 `__attribute__((target("ssse3")))` 分派，保持主程序 x86_64 SSE2 兼容）的精确 GF(256) Cauchy RS 编解码（本原多项式 `0x11d`）、48 字节流 XOR mask、微秒级 GCRA pacer 以及 Phase 6 双向自适应带宽状态机（`2..1000 Mbps`、`STARTUP` 增益 `1.28`、浅层 policer 检测、`active_load >= 0.50` 防塌缩守卫、`>= 50%` 相关丢包守卫、拥塞门控 FEC `L0=0% / L1=10% / L2=25% / L3=40%` 带 `3.0s` 保持）。
- `HysteriaTransport.{hpp,cpp}`：
  - **私有 `planet` 文件自动发现**：通过 ZeroTier 原生 `World::deserialize()` 解析 `homePath/planet` 的 `roots()` 与 `stableEndpoints`，优先 IPv4 自动派生默认信令 URL `http://<planet_root_ip>/hysteria-sig`（可通过 `local.conf` 覆盖 `signalingUrl` / `signalingScheme` / `signalingPort` / `signalingPath`）。Planet root 报文**绝不**加 `HYZT` 封装，保持与未修改的 `myztplanet` 100% 兼容；默认 `allowPlanetDataRelay = false`，拦截 `> 512 B` VL1 大帧经 Planet 中转，但 `<= 512 B` 的发现/HELLO/RENDEZVOUS 控制包始终放行。
  - **零配置默认启用**：默认 `enabled = true`（可通过 `local.conf` 的 `settings.hysteria.enabled = false` 关闭）。
  - **多五元组 UDP 池与 `HYZT` v1 封装**：固定 `24 B` 大端打包头（`magic="HYZT"`, `ver=1`, `flags`: `DATA|PARITY|INPUT_FAST|CAP_HELLO|CAP_ACK|PROBE|PONG|STATS_ACK`）+ `48 B` XOR mask。默认 `kActive=8`（上限 `24`）、`sWarm=2`，`4 MB` UDP 收发缓冲，Make-Before-Break 主动端口轮换（默认 `25s`）与 `>= 50%` 相关丢包守卫。
  - **未补丁节点透明兼容**：`trySend()` 对未确认 `HYZT` 的对端仅限速发送 `CAP_HELLO` 并返回 `false`，由 ZeroTier 原样经标准 UDP 发送 VL1 报文；仅在对端确认 `HYZT` 后切换至多五元组分片、`INPUT_FAST` 小包（`<= 256 B`）双发去重、GF(256) Cauchy RS 校验分片与 GCRA pacer。
  - **单线程安全投递**：解码/RS 恢复后的 VL1 帧进入互斥保护队列并调用 `_phy.whack()`，统一在 `OneServiceImpl::run()` 主线程 drain 并送入 `_node->processWirePacket()`。
  - **低延迟事件循环优化**：Windows 下 `ioLoop()` 包裹 `timeBeginPeriod(1)` / `timeEndPeriod(1)`，且 `select()` 在 `txQueue` 非空或 `delayQueue` 到期时采用 `0 us` 非阻塞轮询（其余上限 `250 us`），`recvfrom()` 突发上限 `256`。
  - **内置可选 QoS 阻断模拟器与自测入口**：生产环境默认关闭（`simBlockMbps = 0.0`），可通过 `local.conf` 或 `--hysteria-selftest` 启用 `10×100ms` 滑动桶 + `> simBlockMbps` 触发 `simBlockedDropRate` 丢包模拟。

### 2.2 上游 ZeroTier 仅最小改动 6 个文件
1. `version.h`：保持 `1.16.2`，增加 `ZEROTIER_HYSTERIANET_VERSION` 与 `ZEROTIER_ONE_VERSION_DISPLAY`。
2. `one.cpp`：拦截 `--hysteria-selftest`；`-v` 输出 `1.16.2+hysterianet`。
3. `service/OneService.cpp`：初始化/热加载 `_hysteria`、主循环 drain + `_phy.whack()`、`nodeWirePacketSendFunction` 拦截、`setMtu` 安全钳制（默认 `1280`）、`GET /status` 扩展及新增 `GET /hysteria` 接口。
4. `objects.mk`：向 `ONE_OBJS` 添加 `hysteria_fec_pacer.o` 与 `HysteriaTransport.o`。
5. `make-linux.mk`：支持 `ZT_DISABLE_SSO=1` 纯 C/C++17 构建（跳过 Rust/`zeroidc`/`libzeroidc.a`）。
6. `windows/ZeroTierOne/ZeroTierOne.vcxproj`：`Release|x64` 移除 `ZT_SSO_ENABLED=1`、`zeroidc.lib` 与 `rustybits\target\...`，增加 `winmm.lib`，设置 `UseOfMfc=false` 并排除仅含 `afxres.h` 的空 `ZeroTierOne.rc`。

编译警告情况：
- Linux（`gcc/g++ 13.3.0`，耗时 `49.37s`）：`total_warnings=10`（全部来自上游源码），**`hysterianet_warnings=0`**。
- Windows（MSVC `v145`，耗时 `10.81s`）：**`HysteriaTransport.cpp`、`one.cpp`、`OneService.cpp` 均 0 警告**。

---

## 3. 私有 `planet` 文件自动发现与兼容性测试

在两端均使用真实私有 `planet` 文件（`--hysteria-selftest --planet <path>`）验证，**未向命令行或配置传入任何信令 URL 或 IP**：

| 平台 | JSON 文件 | `valid` | `world_id` | Root ID | 提取 `stable_endpoints` | 自动派生 `signaling_urls` |
| --- | --- | :---: | ---: | --- | --- | --- |
| Linux `x86_64` | `results_p7/linux_x64_planet.json` | `true` | `149604618` | `<ZT_PLANET_ROOT>` | `["<VPS_PUBLIC_IP>/9994"]` | `["http://<VPS_PUBLIC_IP>/hysteria-sig"]` |
| Windows `x86_64` | `results_p7/win_x64_planet.json` | `true` | `149604618` | `<ZT_PLANET_ROOT>` | `["<VPS_PUBLIC_IP>/9994"]` | `["http://<VPS_PUBLIC_IP>/hysteria-sig"]` |

`--hysteria-selftest --compat-test` 在 Linux 与 Windows 双端均返回：
- `ok=true`, `ssse3=true`, `wire_pack_unpack_ok=true`, `rs_cauchy_3_erasure_ok=true`, `cap_negotiation_ok=true`, `bw_budget_invariant_ok=true`。

---

## 4. 内置 `5.0 Mbps / 80%` UDP 阻断 A/B 基准测试（真实 Loopback UDP）

测试条件：单五元组阻断阈值 `5.0 Mbps`，触发后丢包率 `80%`，模拟 RTT `30.0 ms`，时长 `8.0s`。`--mode both` 同条件对比 `baseline`（单五元组、无 FEC、无分片）与 `hysteria`（多五元组池 + GF(256) Cauchy RS FEC + GCRA pacing）。

| 平台 & 场景 | 模式 | `k_active` | Goodput (Mbps) | 阻断前/原始丢包 | 纠错后丢包 (`post_fec_loss`) | 恢复包数 | 单五元组峰值 (Mbps) | 触发阻断 (`trips`) | FEC 开销 | RTT P50 / P95 / P99 (ms) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| **Linux** `55M, 5% loss` | baseline | 1 | `11.09` | `79.85%` | `79.85%` | `0` | `55.01` | `1` | `0.00%` | `30.20 / 30.20 / 30.21` |
| **Linux** `55M, 5% loss` | **hysteria** | `21` | **`54.88`** | `4.98%` | **`0.223%`** | `2,205` | **`3.35`** | **`0`** | `27.80%` | **`31.08 / 31.77 / 31.94`** |
| **Linux** `55M, 10% loss` | baseline | 1 | `10.47` | `80.96%` | `80.96%` | `0` | `55.01` | `1` | `0.00%` | `30.20 / 30.20 / 30.22` |
| **Linux** `55M, 10% loss` | **hysteria** | `23` | **`54.98`** | `10.13%` | **`0.048%`** | `4,627` | **`3.68`** | **`0`** | `53.24%` | **`31.24 / 31.77 / 31.94`** |
| **Linux** `20M, 5% loss` | baseline | 1 | `4.35` | `78.26%` | `78.26%` | `0` | `20.01` | `1` | `0.00%` | `30.72 / 30.74 / 30.75` |
| **Linux** `20M, 5% loss` | **hysteria** | `8` | **`19.95`** | `4.91%` | **`0.276%`** | `793` | **`3.22`** | **`0`** | `28.07%` | **`32.64 / 34.56 / 34.56`** |
| **Windows** `55M, 5% loss` | baseline | 1 | `11.09` | `79.85%` | `79.85%` | `0` | `55.01` | `1` | `0.00%` | `30.20 / 30.37 / 30.40` |
| **Windows** `55M, 5% loss` | **hysteria** | `21` | **`54.82`** | `4.98%` | **`0.332%`** | `2,121` | **`3.39`** | **`0`** | `27.77%` | `37.53 / 45.04 / 47.48` |
| **Windows** `55M, 10% loss` | baseline | 1 | `10.47` | `80.96%` | `80.96%` | `0` | `55.01` | `1` | `0.00%` | `30.20 / 30.37 / 30.40` |
| **Windows** `55M, 10% loss` | **hysteria** | `23` | **`54.98`** | `10.13%` | **`0.046%`** | `4,686` | **`3.71`** | **`0`** | `53.25%` | `36.83 / 46.78 / 52.54` |

> **诚实边界说明**：
> - Linux 上 `55M` 场景 `RTT P95 = 31.77 ms`（仅物理/模拟 RTT `30 ms` 的 **105.9%**，优于 `<= 125%` 目标）。
> - Windows 上经 `timeBeginPeriod(1)` 与非阻塞 `select()` 优化后，`RTT P95` 已从初版 `60.57 / 59.87 ms` 分别降至 **`45.04 / 46.78 ms`**（降幅 `25.6% / 21.9%`），仍受 Windows Winsock2 用户态 `select()` 调度粒度影响（约 `+15 ms`），但真实链路无模拟 `delayQueue` 排队且 `P50=36.83~37.53 ms`，吞吐与抗丢包（`54.98 Mbps`, `0.046%`）完全达标。

---

## 5. 隔离守护进程实测（真实 `myztplanet` 与零中转 VPS 信令）

全部测试均使用独立临时 homeDir 与自定义端口（`19993..19997`），未触碰本机 `C:\ProgramData\ZeroTier\One\`、`sunshine.conf` 与 `10.0.0.219` 系统 `zerotier-one`（PID `450519`）。

1. **Windows 零配置默认值 & Opt-Out 验证（`results_p7/win_x64_daemon_smoke.json`）**：
   - 无 `local.conf`（默认）：`version="1.16.2"`, `online=true`, **`enabled=true`**, **`running=true`**, `kActive=8`, `activePorts=[52920..52927]`, `signalingUrls=["http://<VPS_PUBLIC_IP>/hysteria-sig"]`, **`signalingSuccess=1, signalingFail=0`**, `planetPassedPkts=6, planetRelayDroppedPkts=0`。
   - `local.conf` 设置 `enabled=false`：`online=true`, `enabled=false`, `running=false`, `activePorts=[]`, `signalingSuccess=0`。
2. **Linux 同机双守护进程互通（`results_p7/linux_x64_dual_daemon.json`，`nodeA:19994` & `nodeB:19995`）**：
   - 双方均 `version="1.16.2"`, **`online=true`**, `hysteria.running=true`, 自动派生信令 URL `["http://<VPS_PUBLIC_IP>/hysteria-sig"]`；
   - `nodeA`：`signalingSuccess=4, signalingFail=0, signalingPeersDiscovered=3, knownPeers=1, txBytesWire=288`；
   - `nodeB`：`signalingSuccess=4, signalingFail=0, signalingPeersDiscovered=4, knownPeers=1, txBytesWire=384`；
   - VPS `data_relay_bytes` 前/后均为 **`0`**；清理后 `leftover_test_procs=[]`，系统 `zerotier-one` PID `450519` 保持运行。
3. **Windows ↔ Linux 跨平台实测（`results_p7/cross_os_win_linux_smoke.json`）**：
   - 本地 Windows（`3a063c19d3`, `-p19996`）：`online=true`, `hysteria.running=true`, `signalingSuccess=5`, `signalingPeersDiscovered=5`, `knownPeers=1`, `txBytesWire=480`；
   - 远端 Linux `10.0.0.219`（`cbabe56189`, `-p19997`）：`online=true`, `hysteria.running=true`, `signalingSuccess=7`, `signalingPeersDiscovered=6`, `knownPeers=1`, `txBytesWire=576`；
   - VPS `data_relay_bytes` 前/后均为 **`0`**；双端测试目录均已自动清理。

---

## 6. 生产部署替换与回滚说明（无需任何额外 CLI 参数）

补丁版已默认开启 HysteriaNet 并自动解析 `planet` 文件，替换二进制重启服务即可生效。

### 6.1 Linux (`x86_64`, `systemd`)
```bash
# 1. 备份原二进制
sudo cp -a /usr/sbin/zerotier-one /usr/sbin/zerotier-one.orig-1.16.x

# 2. 停止服务、替换并赋予可执行权限
sudo systemctl stop zerotier-one
sudo install -m 0755 dist/linux-x86_64/zerotier-one /usr/sbin/zerotier-one
sudo systemctl start zerotier-one

# 3. 验证版本与 HysteriaNet 状态
zerotier-one -v
AUTH=$(sudo cat /var/lib/zerotier-one/authtoken.secret)
curl -s -H "X-ZT1-Auth: $AUTH" http://127.0.0.1:9993/hysteria | python3 -m json.tool

# 回滚（如需）
sudo systemctl stop zerotier-one
sudo cp -a /usr/sbin/zerotier-one.orig-1.16.x /usr/sbin/zerotier-one
sudo systemctl start zerotier-one
```

### 6.2 Windows (`x86_64`, 管理员 PowerShell)
```powershell
# 1. 停止服务并备份原二进制
Stop-Service ZeroTierOneService
Copy-Item "C:\ProgramData\ZeroTier\One\zerotier-one_x64.exe" "C:\ProgramData\ZeroTier\One\zerotier-one_x64.exe.orig" -Force

# 2. 替换为补丁版并启动服务
Copy-Item "c:\Users\haoa\Downloads\HysteriaNet\dist\windows-x86_64\zerotier-one_x64.exe" "C:\ProgramData\ZeroTier\One\zerotier-one_x64.exe" -Force
Start-Service ZeroTierOneService

# 3. 验证版本与状态
& "C:\ProgramData\ZeroTier\One\zerotier-one_x64.exe" -v
$tok = (Get-Content "C:\ProgramData\ZeroTier\One\authtoken.secret" -Raw).Trim()
Invoke-RestMethod -Headers @{ "X-ZT1-Auth" = $tok } -Uri "http://127.0.0.1:9993/hysteria"

# 回滚（如需）
Stop-Service ZeroTierOneService
Copy-Item "C:\ProgramData\ZeroTier\One\zerotier-one_x64.exe.orig" "C:\ProgramData\ZeroTier\One\zerotier-one_x64.exe" -Force
Start-Service ZeroTierOneService
```

如需临时关闭或调整参数（如 `kActive`、`perTupleCapMbps`、`signalingUrl`、`mtu`），参考 `configs/local.conf.hysteria.example` 写入 ZeroTier home 目录下的 `local.conf` 即可（无需重编译）。
