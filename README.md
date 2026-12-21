# ZT-loomix

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)
[![Base: ZeroTier One 1.16.2](https://img.shields.io/badge/ZeroTier%20One-1.16.2%2Bloomix-blue.svg)](patches/zerotier-1.16.2-loomix.patch)
[![Arch: x86_64](https://img.shields.io/badge/arch-x86__64%20(Linux%20%26%20Windows)-informational.svg)](docs/USER_GUIDE.md)

**ZT-loomix** 是基于 **ZeroTier One `1.16.2`** 原生补丁的抗跨网 NAT4 UDP 阻断与低延迟串流优化方案（仅支持 `x86_64`：Linux 与 Windows）。它把多五元组 UDP 池、Make-Before-Break 主动端口轮换、GF(256) Cauchy Reed-Solomon FEC、微秒级 GCRA pacing、双向带宽自适应以及 **私有 `planet` 文件自动发现信令服务器** 直接编译进 ZeroTier 守护进程，替换二进制即可生效，无需运行外部长命令行桥接。

> **免责声明与协议说明**：本项目原创代码、补丁、脚本、文档与配置模板采用 [`MITNC-1.0`](LICENSE)（`https://github.com/the-shop/mitnc`）许可协议。补丁所应用的 **ZeroTier One `1.16.2`** 上游源码仍遵循其原有协议（MPL-2.0 等上游许可证声明）。仓库中所有真实公网 IP、网络 ID、域名、私钥路径与凭据均已脱敏并外置到 `.env` 模板。

## 核心特性

- **零配置 `planet` 自动发现信令**：通过 ZeroTier 原生 `World::deserialize()` 读取 `planet` 中的 `roots().stableEndpoints`，自动派生信令地址 `http://<planet_root_ip>/loomix-sig`（支持 `local.conf` 覆盖与 404 回退 `/hysteria-sig`），源码与二进制零硬编码 IP。
- **对抗低阈值单流 UDP 阻断**：内置多五元组 UDP Socket 池（默认 `kActive=8`, `sWarm=2`，上限 `24`），单五元组限速低于阻断阈值（默认 `4.0 Mbps < 5.0 Mbps`），配合 Make-Before-Break 主动端口轮换与 `>= 50%` 相关丢包守卫。
- **高丢包纠错与低延迟控制**：精确 GF(256) Cauchy RS FEC（SSSE3 运行时分派，`L0–L3` 拥塞门控 + `3.0s` 保持）、微秒级 GCRA pacer、`INPUT_FAST` 小包（`<= 256 B`）双发去重、自动安全钳制 `1280 B` MTU。
- **100% 向后兼容未补丁 ZeroTier 与私有 `planet`**：
  - 发往 `planet` 根服务器的报文绝不加 `LMXT` 封装；
  - 对未补丁对端仅限速发送 `CAP_HELLO` 并透明回退标准 VL1 UDP；
  - 默认 `allowPlanetDataRelay = true`，保证跨网 NAT4 打洞完成前 SSH / TLS / 控面不中断；
  - `GET /status` 保留 `"version": "1.16.2"` 兼容官方 Desktop UI，新增 `loomixVersion`、`loomix` 字段与独立 `GET /loomix` 接口。
- **零中转控面 VPS**：公网服务器仅承载 `< 10 KB/s`、`data_relay_bytes = 0` 的轻量 JSON 信令（`POST /register`、`GET /stats`），绝不中转视频流数据。

## 实测性能摘要（`5.0 Mbps / 80%` UDP 阻断模拟，`30 ms` RTT）

| 平台 | 场景 | 基线 (单五元组) | **ZT-loomix (`1.16.2+loomix`)** |
| --- | --- | --- | --- |
| Linux `x86_64` | `55 Mbps`, `5%` 背景丢包 | `11.15 Mbps`, `trips=1` | **`54.99 Mbps`, `post_fec=0.029%`, `trips=0`, `RTT P95=31.77 ms`** |
| Windows `x86_64` | `55 Mbps`, `5%` 背景丢包 | `11.15 Mbps`, `trips=1` | **`54.92 Mbps`, `post_fec=0.169%`, `trips=0`, `RTT P95=32.82 ms`** |
| Linux `x86_64` | `55 Mbps`, `10%` 背景丢包 | `10.47 Mbps`, `trips=1` | **`54.98 Mbps`, `post_fec=0.048%`, `trips=0`, `RTT P95=31.77 ms`** |

更多历史对比数据（Python 原型 → 纯 C 驻留桥接 → 原生补丁版）与限制说明见 [`docs/`](docs/)。

## 文档导航

- **使用文档**：[`docs/USER_GUIDE.md`](docs/USER_GUIDE.md)（下载/替换部署、VPS 信令搭建、`local.conf` 参数、自测与回滚）
- **开发者文档**：[`docs/DEVELOPER_GUIDE.md`](docs/DEVELOPER_GUIDE.md)（目录结构、协议帧格式、`planet` 发现与线程模型、外部配置构建、测试与安全检查）
- **架构与阶段报告**：
  - [`00-architecture-overview.md`](docs/00-architecture-overview.md) / [`01-nat4-traversal-and-signaling.md`](docs/01-nat4-traversal-and-signaling.md) / [`02-anti-qos-and-transport.md`](docs/02-anti-qos-and-transport.md) / [`03-flow-control-fec-and-streaming.md`](docs/03-flow-control-fec-and-streaming.md)
  - [`09-patched-zerotier-report.md`](docs/09-patched-zerotier-report.md) / [`10-loomix-rename-and-deploy.md`](docs/10-loomix-rename-and-deploy.md)

## 快速开始

1. 从 [GitHub Releases](../../releases) 下载对应平台产物并校验 `SHA256SUMS.txt`：
   - Linux `x86_64`：`zerotier-one`（静态内置 `miniupnpc`，仅依赖标准 glibc/libstdc++）
   - Windows `x86_64`：`zerotier-one_x64.exe`
2. 备份原文件后替换并重启 ZeroTier 服务（详见 [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md)）。
3. 无需手动配置参数，执行验证：
   ```bash
   zerotier-one -v
   # 输出: 1.16.2+loomix
   ```

## 目录结构

```text
ZT-loomix/
├── configs/                  # 可选配置与构建配置模板 (build.env.example, local.conf.loomix.example)
├── deploy/                   # VPS 信令与 Sunshine VM 部署脚本及 deploy.env.example
├── docs/                     # 使用文档、开发者文档与架构/实测报告
├── native/                   # 独立纯 C11 加速库与驻留桥接参考实现
├── patches/                  # 基于 ZeroTierOne 1.16.2 的可复现 UTF-8 补丁
├── results/                  # 按阶段归档的脱敏基准测试与部署验证数据 (p2–p8)
├── scripts/                  # 双端构建、原子部署、跨端验证、env_config 与敏感信息扫描脚本
├── src/hysterianet/          # Python 参考原型、信令服务端与自适应带宽算法
├── tests/                    # 单元测试套件 (48 tests)
├── LICENSE                   # MITNC-1.0 许可协议
└── README.md
```

## 许可协议

本项目原创内容基于 **[`MITNC-1.0`](LICENSE)**（*MIT + NO CLAUDE License*, `SPDX-License-Identifier: LicenseRef-MITNC-1.0`）发布，详见 [`https://github.com/the-shop/mitnc`](https://github.com/the-shop/mitnc)。
