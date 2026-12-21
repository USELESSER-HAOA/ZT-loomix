# ZT-loomix 开发者文档（Developer Guide）

本文档说明 **ZT-loomix** 的代码架构、ZeroTier One `1.16.2` 补丁设计、`LMXT` 线协议、线程模型、外置敏感配置构建流程与测试规范。

---

## 1. 架构与模块划分

项目包含两部分：
1. **生产级原生补丁（主产物）**：[`patches/zerotier-1.16.2-loomix.patch`](../patches/zerotier-1.16.2-loomix.patch)
   - 新增自包含跨平台模块 `ext/loomix/`：
     - `loomix_fec_pacer.{h,c}`：GF(256) Cauchy RS 编解码（本原多项式 `0x11d`、第 0 行纯 XOR、`p >= 1` 行 Cauchy 系数、GCC/Clang 运行时 `__attribute__((target("ssse3")))` 分派、MSVC `Interlocked*` + `<intrin.h>` + `winmm.lib`）、48 字节 XOR mask、微秒级 GCRA pacer、双向自适应带宽状态机。
     - `LoomixTransport.{hpp,cpp}`：私有 `planet` 解析与信令 URL 自动派生、多五元组 UDP Socket 池、Make-Before-Break 轮换与相关丢包守卫、`LMXT` v1 封包/解包、`CAP_HELLO -> CAP_ACK` 协商、独立 I/O 线程与低优先级信令线程、内置可选 QoS 阻断模拟器与 `--loomix-selftest` 入口。
   - 上游 ZeroTier One `1.16.2` **仅最小改动 6 个文件**：
     - `version.h`：保持 `1.16.2`，定义 `ZEROTIER_LOOMIX_VERSION` 与 `ZEROTIER_ONE_VERSION_DISPLAY`。
     - `one.cpp`：早期拦截 `--loomix-selftest`；`-v` 输出 `1.16.2+loomix`。
     - `service/OneService.cpp`：初始化/热重载 `_loomix`、主循环 drain + `_phy.whack()`、`nodeWirePacketSendFunction()` 钩子、`setMtu()` 安全钳制、`GET /status` 扩展及新增 `GET /loomix`。
     - `objects.mk`：向 `ONE_OBJS` 追加 `loomix_fec_pacer.o` 与 `LoomixTransport.o`。
     - `make-linux.mk`：支持 `ZT_DISABLE_SSO=1` 纯 C/C++17 构建（跳过 Rust / `zeroidc`）。
     - `windows/ZeroTierOne/ZeroTierOne.vcxproj`：`Release|x64` 移除 `ZT_SSO_ENABLED=1` / `zeroidc.lib` / `rustybits\target\...`，添加 `winmm.lib`，设 `UseOfMfc=false` 并排除空 `ZeroTierOne.rc`。
2. **参考原型与配套工具**：
   - `src/hysterianet/`：Python 原型、信令服务端 `signaling_server.py`、Sunshine/Moonlight 压测端、自适应带宽算法。
   - `native/`：独立纯 C11 加速库 `libhysteria_native` 与驻留桥接参考实现 `hysteria_bridge.c`。
   - `tests/`：48 项单元测试。

---

## 2. `LMXT` v1 线协议与向后兼容性

所有整数字段均采用 **大端序（network byte order）手动编解码**，无 C struct 对齐风险（跨 Windows MSVC 与 Linux GCC 100% 一致）：

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   Magic = "LMXT" (0x4C4D5854)                 |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Version (1)  |     Flags     |          Stripe ID (hi)       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|        Stripe ID (lo)         |   Shard Idx   |       K       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|       M       |   Reserved    |          Payload Len          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                              Seq                              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Timestamp (us, trunc)                   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|              Masked Payload (48-byte XOR stream mask)         |
+---------------------------------------------------------------+
```

- **Flags**：`DATA (0x01)`, `PARITY (0x02)`, `INPUT_FAST (0x04)`, `CAP_HELLO (0x08)`, `CAP_ACK (0x10)`, `PROBE (0x20)`, `PONG (0x40)`, `STATS_ACK (0x80)`。
- **能力协商与兼容策略**：
  - `isPlanetEndpoint()` 命中 → **原样放行**，绝不封装；
  - 对端未确认 `lmxt1` → 限速发 `CAP_HELLO` 并返回 `false`，交由 ZeroTier 原生 socket 发送原始 VL1 帧；
  - 收到合法 `LMXT` 握手/探测且存在存活五元组 → 标记 `loomixActive = true`，切换多五元组分片 + RS FEC + `INPUT_FAST` 双发。

---

## 3. 线程模型与 ZeroTier 核心不变量

- ZeroTier `Node::processWirePacket()` **必须在 `OneServiceImpl::run()` 主线程中调用**。
- `LoomixTransport` 的实时 `ioLoop()` 线程负责 `select()` 多 socket 收发、Windows `timeBeginPeriod(1)` 高精度定时、GCRA pacing、RS 解码与去重；恢复后的 VL1 帧推入互斥保护 `std::deque<InboundPacket>` 并触发 `wakeCallback()`（绑定 `_phy.whack()`），由主循环安全 drain。
- 独立低优先级信令线程使用 ZeroTier 自带 `ext/cpp-httplib/httplib.h`（2s 超时），**绝不阻塞数据面**。

---

## 4. 从源码构建（外置敏感配置）

所有主机地址、SSH 密钥路径、MSBuild 路径、WSL 发行版及密码均外置于 gitignore 忽略的本地配置文件，**严禁硬编码到脚本中**：

```bash
cp configs/build.env.example configs/build.env
cp deploy/deploy.env.example deploy/deploy.env
```

### 4.1 应用补丁到上游 ZeroTierOne `1.16.2`
```bash
git clone --depth 1 --branch 1.16.2 https://github.com/zerotier/ZeroTierOne.git third_party/ZeroTierOne
git -C third_party/ZeroTierOne apply ../../patches/zerotier-1.16.2-loomix.patch
```

### 4.2 构建 Linux `x86_64`（推荐内置静态 `miniupnpc`）
- **直接本地编译**：
  ```bash
  cd third_party/ZeroTierOne
  make -f make-linux.mk -j$(nproc) \
    ZT_DISABLE_SSO=1 ZT_NONFREE=0 MINIUPNPC_IS_NEW_ENOUGH=0 \
    CC=gcc CXX=g++ zerotier-one
  ```
- **或使用自动化脚本**（读取 `configs/build.env` 中的 `LOOMIX_LINUX_BUILD_HOST` 与 `NODE_PW`）：
  ```bash
  python scripts/build_zt_linux.py
  ```
  产物输出至 `dist/linux-x86_64/zerotier-one`。编译选项 `MINIUPNPC_IS_NEW_ENOUGH=0` 可避免动态依赖宿主机 `libminiupnpc.so.17`，保证产物跨发行版便携。

### 4.3 构建 Windows `x86_64`（MSVC, 零 Rust 依赖）
在 `configs/build.env` 中确认 `LOOMIX_MSBUILD_PATH`（需包含 ATL 头文件，如 VS 18 Professional `v145`）与 `LOOMIX_WINDOWS_SDK`（如 `10.0.26100.0`），然后执行：
```powershell
powershell -ExecutionPolicy Bypass -File scripts/build_zt_windows.ps1
```
产物输出至 `dist/windows-x86_64/zerotier-one_x64.exe`。

---

## 5. 原子部署脚本（带自动回滚看门狗）

在 `deploy/deploy.env` 填写目标主机、密钥路径与运行时凭据后：
```bash
python scripts/deploy_zt_loomix.py --hosts 220,219
```
脚本依次执行：SHA-256 校验 → 预检（`-v` / `--compat-test` / 真实 `--planet`）→ 首次备份 `/usr/sbin/zerotier-one.orig-pre-loomix` → 脱离式原子替换（`setsid -f`）→ 25 秒内确认 `"online":true` 与虚拟网段存在，失败则自动回滚。

> **排障提示**：跨网 NAT4 环境下如从 WSL2 发起 SSH 卡在 `expecting SSH2_MSG_KEX_ECDH_REPLY`，在 SSH 参数中加入 `-o KexAlgorithms=curve25519-sha256`（脚本已内置）。

---

## 6. 测试与提交前安全扫描

```bash
# 运行 Python / Native 单元测试（48 tests）
PYTHONPATH=src python -m unittest discover -s tests -v

# 运行原生补丁内置自测
./dist/linux-x86_64/zerotier-one --loomix-selftest --compat-test

# 提交前敏感信息扫描
python scripts/check_secrets.py
```

提交规范：新增或修改构建/部署脚本时，请确保所有环境相关参数均通过 `scripts/env_config.py` 从 `configs/build.env` 或 `deploy/deploy.env` 读取，绝不将真实 IP、密钥路径或凭据写入代码或提交历史。
