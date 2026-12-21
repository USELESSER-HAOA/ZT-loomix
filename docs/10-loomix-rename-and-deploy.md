# ZeroTier One `1.16.2+loomix` 更名重编与 `10.0.0.220` / `10.0.0.219` 实机部署报告

## 1. 更名范围（`hysterianet` → `loomix`）

已将 ZeroTier One `1.16.2` 内置优化模块完整更名为 **`loomix`**，并保留对旧路径/配置键的平滑兼容回退：

- 源码目录：`third_party/ZeroTierOne/ext/loomix/{loomix_fec_pacer.{h,c}, LoomixTransport.{hpp,cpp}}`（已移除 `ext/hysterianet/`）。
- 协议标识：Wire magic `"LMXT"`（`0x4C,0x4D,0x58,0x54`）、能力字 `"lmxt1"`、模块版本 `"loomix-1.0"`、CLI `-v` 输出 **`1.16.2+loomix`**。
- 自测与 HTTP API：CLI `--loomix-selftest`、HTTP `GET /loomix`；`GET /status` 保留 `"version": "1.16.2"` 并新增 `"loomixVersion": "loomix-1.0"` 与 `"loomix": { ... }`。
- 私有 `planet` 自动派生信令地址：默认 `http://<planet_root_ip>/loomix-sig`（若返回 404 自动回退 `/hysteria-sig/register`）；`local.conf` 默认读取 `settings.loomix`（若缺失则回退 `settings.hysteria`）。
- VPS `<VPS_PUBLIC_IP>` Nginx 新增无停机别名 `location /loomix-sig/` → `http://127.0.0.1:44300/hysteria-sig/`（保留原 `/hysteria-sig/` 与 `<EXISTING_SITE_DOMAIN>` 不变；备份 `/etc/nginx/default.loomix-sig.bak.20261220210511`）。

## 2. 实机部署期间发现并修复的 2 个关键问题

1. **Linux 便携性（`libminiupnpc.so.17` 缺失）**：在 `10.0.0.220` 上编译时因系统存在 `/usr/include/miniupnpc/miniupnpc.h` 自动动态链接了 `libminiupnpc.so.17`，被 `10.0.0.219` 预检拦截。已改为 `MINIUPNPC_IS_NEW_ENOUGH=0` 强制静态内置 `ext/miniupnpc/`，确保 `ldd` 仅依赖标准系统库（`libstdc++.so.6`, `libm.so.6`, `libgcc_s.so.1`, `libc.so.6`）。
2. **`allowPlanetDataRelay` 默认值导致未打洞前 `> 512 B` SSH 断流**：初版默认 `allowPlanetDataRelay = false`，在跨网 NAT4 节点直连打洞成功前会丢弃经 Planet 中转的 `> 512 B` TCP/SSH 握手包（实测 `10.0.0.219` `ping 200B` 正常、`600B` 丢包）。已通过在 `10.0.0.220` 临时下发 `advmss 300` 路由将双向 TCP 分段压至 `< 512 B` 成功热修复 `10.0.0.219`（零回滚），并将源码默认 `allowPlanetDataRelay` 改为 **`true`** 后重建双端二进制重新部署（`configs/local.conf.loomix.example` 中已注明仅在确认直连可用时再设为 `false`）。

## 3. 最终产物与基准校验（`x86_64`）

| 产物 | 路径 | 大小 | SHA-256 | `-v` | `55M, 5% loss, 5M/80%` A/B |
| --- | --- | ---: | --- | --- | --- |
| **Linux x86_64** | `dist/linux-x86_64/zerotier-one` | `3,369,104 B` | `5ce14d26931fa254a675ed8299f202ff25cc590186fd1dff05e997280fb3a87f` | `1.16.2+loomix` | baseline `11.15M` → **`54.99M`, `post_fec=0.029%`, `trips=0`, `P95=31.77ms`** |
| **Windows x86_64** | `dist/windows-x86_64/zerotier-one_x64.exe` | `2,781,696 B` | `95d590f07a6556a6fa4d5c7a6fbd91eb85b252360139c5177450f97bdea10c4d` | `1.16.2+loomix` | baseline `11.15M` → **`54.92M`, `post_fec=0.169%`, `trips=0`, `P95=32.82ms`** |
| **源码补丁** | `patches/zerotier-1.16.2-loomix.patch` | `158,331 B` | — | — | 仅改动上游 6 文件（UTF-8） |
| **可选配置示例** | `configs/local.conf.loomix.example` | — | — | — | 默认零配置开启 |

- 零硬编码扫描：`ext/loomix/`、`patches/zerotier-1.16.2-loomix.patch`、`configs/local.conf.loomix.example`、`scripts/deploy_zt_loomix.py` 及双端二进制共 `9/9` 文件均 **0 命中**（无 VPS 公网 IP、无密码明文）。
- 原始结果：`results/p8/linux_x64_loomix_verify.json`、`results/p8/win_x64_loomix_verify.json`、`results/p8/live_deploy_220_219.json`。

## 4. `10.0.0.220` 与 `10.0.0.219` 实机部署状态

| 主机 | ZT 地址 | 部署结果 | `zerotier-one -v` | SHA-256 匹配 | `online` | `loomix` 运行 | `signalingUrls` | `sig_ok / fail` | `knownPeers` | `planetRelayDroppedPkts` | 备份路径 |
| --- | --- | --- | --- | :---: | :---: | :---: | --- | :---: | ---: | ---: | --- |
| **`10.0.0.220`** | `9c98f6b9bd` | `SWAP_OK (t=5s)` | `1.16.2+loomix` | `true` | `true` | `true` (`k=8, s=2, mtu=1280`) | `http://<VPS_PUBLIC_IP>/loomix-sig` | `4 / 0` | `14` | `0` | `/usr/sbin/zerotier-one.orig-pre-loomix` |
| **`10.0.0.219`** | `baed8a5984` | `SWAP_OK (t=5s)` | `1.16.2+loomix` | `true` | `true` | `true` (`k=8, s=2, mtu=1280`) | `http://<VPS_PUBLIC_IP>/loomix-sig` | `2 / 0` | `5` | `0` | `/usr/sbin/zerotier-one.orig-pre-loomix` |

- **双端互通验证（`10.0.0.219` → `10.0.0.220`）**：
  - `ping -c 4 10.0.0.220`：`4/4 received`, **`0% loss`**, `rtt min/avg/max/mdev = 52.140 / 52.340 / 52.561 / 0.157 ms`。
  - `curl http://10.0.0.220:47989/serverinfo`：HTTP `200`（`Elysia`）。
  - 注：当前两节点间因跨网 NAT4 尚未形成直连路径，因此 `activeLoomixPeers=0`（`capHellosSent`: 220=`133` / 219=`11`），待直连打洞或同局域网/开放端口互通后会自动升级为 `LMXT` 多五元组加速模式。
- **旁路服务与本机安全核验**：
  - `10.0.0.220`：`zerotier-one`、`hysteria-zt-mesh.service`、`hysteria-bridge-host.service` 均为 `active`，Sunshine (`Elysia`) 正常响应。
  - `10.0.0.219`：原有 `hysteria client`（PID `3519558`）保持运行未受影响。
  - VPS `<VPS_PUBLIC_IP>`：`/loomix-sig/stats` HTTP `200`，**`data_relay_bytes=0`**，`rejected_413=0`，`rejected_429=0`，`avg_10s_bps=273.9 B/s`。
  - 本机 Windows：`C:\Program Files\Sunshine\config\sunshine.conf` SHA-256 未变（`19FAC673DEFA133D253600983356550471972D70E71EF1D00EF7768B29801954`）；本机当前运行 `1.16.2+hysterianet`（未自动覆盖，可随时按需替换为新编译的 `dist/windows-x86_64/zerotier-one_x64.exe`）。

## 5. 回滚命令（如需）
```bash
sudo systemctl stop zerotier-one
sudo cp -af /usr/sbin/zerotier-one.orig-pre-loomix /usr/sbin/zerotier-one
sudo systemctl start zerotier-one
```
