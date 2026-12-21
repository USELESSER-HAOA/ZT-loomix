# ZT-loomix 使用文档（User Guide）

本指南面向最终用户，说明如何安装、配置、验证与回滚 **ZeroTier One `1.16.2+loomix`**（Linux `x86_64` 与 Windows `x86_64`）。

---

## 1. 环境要求

- **操作系统与指令集**：Linux `x86_64`（glibc ≥ 2.39，无额外 `libminiupnpc` 依赖）或 Windows 10/11 `x86_64`。
- **ZeroTier 网络**：支持官方与私有 `planet`；**推荐私有 `planet`**，节点会在启动时自动从 `planet` 文件解析信令服务器 IP（`http://<planet_root_ip>/loomix-sig`）。
- **零中转信令服务（可选但推荐）**：若在私有 `planet` 同一台公网服务器上部署了 `src/signaling_server.py`（见第 4 节），双端节点可自动发现彼此多五元组端口池并触发打洞；即使未部署信令服务，ZeroTier 原有连接与 `CAP_HELLO` 直连协商仍可正常回退工作。

---

## 2. 下载与校验

从本仓库 **Releases** 页面下载：
- `zerotier-one`（Linux `x86_64`）
- `zerotier-one_x64.exe`（Windows `x86_64`）
- `SHA256SUMS.txt`

校验示例：
```bash
# Linux
sha256sum -c SHA256SUMS.txt --ignore-missing
```
```powershell
# Windows
Get-FileHash .\zerotier-one_x64.exe -Algorithm SHA256
```

---

## 3. 零配置替换安装

`1.16.2+loomix` **默认开启优化模块**，并默认保留 `allowPlanetDataRelay = true`（确保直连打洞成功前 SSH / TLS / 控制流量不会中断），通常**无需创建 `local.conf`**。

### 3.1 Linux（`systemd`）
```bash
# 1. 备份原二进制
sudo cp -a /usr/sbin/zerotier-one /usr/sbin/zerotier-one.orig-pre-loomix

# 2. 停止服务、替换并启动
sudo systemctl stop zerotier-one
sudo install -m 0755 ./zerotier-one /usr/sbin/zerotier-one
sudo systemctl start zerotier-one

# 3. 验证版本与状态
zerotier-one -v
# 期望输出: 1.16.2+loomix

AUTH=$(sudo cat /var/lib/zerotier-one/authtoken.secret)
curl -s -H "X-ZT1-Auth: $AUTH" http://127.0.0.1:9993/loomix | python3 -m json.tool
```

> 远程通过 ZeroTier SSH 替换时，强烈建议使用 [`scripts/deploy_zt_loomix.py`](../scripts/deploy_zt_loomix.py)（内置 **脱离式原子替换 + 25 秒自动回滚看门狗**，防止断连锁死）。

### 3.2 Windows（管理员 PowerShell）
```powershell
# 1. 停止服务并备份原文件
Stop-Service ZeroTierOneService
Copy-Item "C:\ProgramData\ZeroTier\One\zerotier-one_x64.exe" `
          "C:\ProgramData\ZeroTier\One\zerotier-one_x64.exe.orig-pre-loomix" -Force

# 2. 替换为新二进制并启动服务
Copy-Item ".\zerotier-one_x64.exe" "C:\ProgramData\ZeroTier\One\zerotier-one_x64.exe" -Force
Start-Service ZeroTierOneService

# 3. 验证版本与状态
& "C:\ProgramData\ZeroTier\One\zerotier-one_x64.exe" -v
$tok = (Get-Content "C:\ProgramData\ZeroTier\One\authtoken.secret" -Raw).Trim()
Invoke-RestMethod -Headers @{ "X-ZT1-Auth" = $tok } -Uri "http://127.0.0.1:9993/loomix"
```

---

## 4. 在公网 VPS 上部署零中转信令服务

1. 复制部署配置模板并填写你的环境参数（**不要提交 `deploy.env`**）：
   ```bash
   cp deploy/deploy.env.example deploy/deploy.env
   ```
2. 执行 `deploy/deploy_vps.py`（在 Linux / WSL2 下运行，读取环境变量 `VPS_HOST` / `VPS_USER` / `VPS_PW`）：
   - 将 `src/signaling_server.py` 部署到 `/opt/hysterianet-sig/`，监听 `127.0.0.1:44300`；
   - 配置 `nftables` 回环 `8 KB/s` 限速与 `HTTP 413 (>2048B)` / `HTTP 429 (>8KB/s)` 防护，保证 `data_relay_bytes = 0`；
   - 在 Nginx 中配置 `location /loomix-sig/` 反向代理到 `http://127.0.0.1:44300/hysteria-sig/`（保留原 `/hysteria-sig/` 兼容路径）。
3. 检查信令健康状态：
   ```bash
   curl -s http://<VPS_PUBLIC_IP>/loomix-sig/stats
   ```

---

## 5. 可选配置 `local.conf`

如需覆盖默认参数，参考 [`configs/local.conf.loomix.example`](../configs/local.conf.loomix.example) 保存为 ZeroTier home 目录下的 `local.conf`（Linux: `/var/lib/zerotier-one/local.conf`；Windows: `C:\ProgramData\ZeroTier\One\local.conf`）：

| 参数（位于 `settings.loomix`） | 默认值 | 说明 |
| --- | :---: | --- |
| `enabled` | `true` | 是否启用 Loomix 优化（设为 `false` 可一键关闭） |
| `kActive` | `8` | 活跃五元组 UDP Socket 数（范围 `4..24`；高码率可适当调大以压低单流速率） |
| `sWarm` | `2` | 热备五元组 Socket 数（`1..4`），用于 Make-Before-Break 无缝轮换 |
| `perTupleCapMbps` | `4.0` | 单五元组速率上限（需低于运营商单流阻断阈值，如 `5.0 Mbps`） |
| `rotateIntervalSec` | `25` | 主动端口轮换周期（秒） |
| `fecLevel` | `-1` | `-1` 自动拥塞门控（`L0=0% / L1=10% / L2=25% / L3=40%`），或固定 `0..3` |
| `inputFastMaxBytes` | `256` | 小于等于该字节数的帧启用 `INPUT_FAST` 双发去重 |
| `mtu` | `1280` | 虚拟网卡 MTU 安全钳制值（`0` 表示禁用钳制） |
| `allowPlanetDataRelay` | `true` | 默认允许直连打洞前通过 `planet` 中转；仅在确认直连可用时再设为 `false` |
| `signalingEnabled` | `true` | 是否启用自动信令注册与对端发现 |
| `signalingUrl` | `""` | 留空时自动由 `planet` 派生 `http://<planet_root_ip>/loomix-sig` |
| `simBlockMbps` | `0.0` | 内置 QoS 阻断模拟器阈值（`0.0` 表示关闭） |

---

## 6. 内置自测命令（`--loomix-selftest`）

```bash
# 1. 校验协议打包、RS 纠错、能力协商与带宽预算不变量
zerotier-one --loomix-selftest --compat-test

# 2. 验证私有 planet 文件解析与自动派生的信令 URL
zerotier-one --loomix-selftest --planet /var/lib/zerotier-one/planet

# 3. 本地回环 A/B 抗 UDP 阻断压测（55 Mbps, 30 ms RTT, 5% 丢包, 5M/80% 阻断）
zerotier-one --loomix-selftest --bench \
  --rate-mbps 55 --duration 8 --rtt-ms 30 \
  --loss 0.05 --block-mbps 5.0 --block-drop 0.80 --mode both
```

---

## 7. 回滚

```bash
# Linux
sudo systemctl stop zerotier-one
sudo cp -af /usr/sbin/zerotier-one.orig-pre-loomix /usr/sbin/zerotier-one
sudo systemctl start zerotier-one
```
```powershell
# Windows (管理员 PowerShell)
Stop-Service ZeroTierOneService
Copy-Item "C:\ProgramData\ZeroTier\One\zerotier-one_x64.exe.orig-pre-loomix" `
          "C:\ProgramData\ZeroTier\One\zerotier-one_x64.exe" -Force
Start-Service ZeroTierOneService
```

---

## 8. 常见问题

- **为什么 `activeLoomixPeers` 为 `0`？**  
  只有两端都运行 `1.16.2+loomix` **且建立直连 UDP 路径**（通过 NAT 打洞、开放端口或同局域网）时才会从 `CAP_HELLO` 升级到 `LMXT` 多五元组加速模式；跨网强对称 NAT4 未打洞前会安全保持标准 ZeroTier 连通性。
- **为什么 `GET /status` 里的 `version` 仍显示 `1.16.2`？**  
  这是为了保持与官方 `zerotier_desktop_ui.exe` 和第三方监控脚本 100% 兼容；Loomix 模块信息单独位于 `loomixVersion` 和 `loomix` 字段中。
