#Requires -RunAsAdministrator
<#
.SYNOPSIS
    HysteriaNet — Windows 串流主机（Sunshine）/ 客户端（Moonlight）网络与编码器调优脚本
.DESCRIPTION
    1. 锁定 ZeroTier 虚拟网卡 MTU = 1280 B（破解默认 2800 MTU 分片陷阱）；
    2. 隔离 Windows 动态端口段至 49152-65535，避免与 HysteriaNet 专用段 (36000-41999) 冲突；
    3. 可选优化物理网卡（关闭 RSC / 节能以太网）与系统多媒体网络节流阈值；
    4. 生成并核对与底层 FEC 解耦的 Sunshine 推荐配置片段（fec_percentage=0, packetsize=1200, nvenc_vbv_increase=0；
       注：原版 Sunshine 不存在 nvenc_intra_refresh 配置项，靠无限 GOP + 底层 FEC 避免 IDR 请求风暴）。
.NOTES
    Windows 重要硬限制：
      Winsock 禁止进程使用 SOCK_RAW + IPPROTO_TCP 伪造 TCP 报文（Linux FakeTCP 方案无法直接照搬到 Windows）。
      - 首选：前级部署 Linux / OpenWrt 网关卸载 FakeTCP、RST 抑制与 tc pacing（Windows 保持原生干净栈）；
      - 次选（免驱单机）：仅运行纯用户态 UDP 多五元组跳变；
      - 谨慎（WinDivert/WFP）：可能与 Riot Vanguard / EAC / BattlEye 等内核级反作弊系统冲突！
.EXAMPLE
    .\windows-endpoint-tuning.ps1 -ZeroTierMtu 1280 -IsolateDynamicPorts -TunePhysicalNic -PrintSunshineConfig
.EXAMPLE
    .\windows-endpoint-tuning.ps1 -PhysicalInterfaceName "Ethernet" -DryRun
#>
[CmdletBinding()]
param(
    [string]$ZeroTierInterfacePattern = "*ZeroTier*",
    [string]$PhysicalInterfaceName = "",
    [int]$ZeroTierMtu = 1280,
    [int]$MoonlightPacketSize = 1200,
    [switch]$IsolateDynamicPorts,
    [switch]$TunePhysicalNic,
    [switch]$DisableNetworkThrottling,
    [switch]$PrintSunshineConfig = $true,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Invoke-Step {
    param(
        [Parameter(Mandatory)][string]$Description,
        [Parameter(Mandatory)][scriptblock]$Action
    )
    Write-Host "[STEP] $Description" -ForegroundColor Cyan
    if ($DryRun) {
        Write-Host "  [DRY-RUN] $($Action.ToString().Trim())" -ForegroundColor Yellow
    } else {
        & $Action
    }
}

Write-Host "=================================================================" -ForegroundColor DarkCyan
Write-Host " HysteriaNet Windows Endpoint Tuning (MTU=$ZeroTierMtu, PacketSize=$MoonlightPacketSize)" -ForegroundColor Green
Write-Host "=================================================================" -ForegroundColor DarkCyan

# 1. 锁定 ZeroTier 虚拟网卡 IPv4 / IPv6 MTU = 1280 B
$ztAdapters = @(Get-NetAdapter -Name $ZeroTierInterfacePattern -ErrorAction SilentlyContinue)
if ($ztAdapters.Count -eq 0) {
    Write-Warning "未找到匹配 '$ZeroTierInterfacePattern' 的 ZeroTier 网卡；请确认 ZeroTier 已启动或手动传入 -ZeroTierInterfacePattern。"
} else {
    foreach ($adapter in $ztAdapters) {
        $ifName = $adapter.Name
        Invoke-Step "将 ZeroTier 网卡 '$ifName' 的 IPv4 MTU 锁定为 $ZeroTierMtu B" {
            netsh interface ipv4 set subinterface "$ifName" mtu=$ZeroTierMtu store=persistent | Out-Host
        }
        $ipv6Binding = Get-NetAdapterBinding -Name $ifName -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue
        if ($null -ne $ipv6Binding -and $ipv6Binding.Enabled) {
            Invoke-Step "将 ZeroTier 网卡 '$ifName' 的 IPv6 MTU 锁定为 $ZeroTierMtu B" {
                netsh interface ipv6 set subinterface "$ifName" mtu=$ZeroTierMtu store=persistent | Out-Host
            }
        }
    }
}

# 2. 物理网卡低抖动调优（可选）
if ($TunePhysicalNic) {
    if ([string]::IsNullOrWhiteSpace($PhysicalInterfaceName)) {
        $phys = @(Get-NetAdapter -Physical | Where-Object { $_.Status -eq "Up" })
    } else {
        $phys = @(Get-NetAdapter -Name $PhysicalInterfaceName -ErrorAction Stop)
    }

    foreach ($nic in $phys) {
        $nicName = $nic.Name
        Invoke-Step "禁用物理网卡 '$nicName' 的 Receive Segment Coalescing (RSC) 以降低串流微抖动" {
            Disable-NetAdapterRsc -Name $nicName -ErrorAction SilentlyContinue
        }

        # 安全检查网卡高级属性是否存在后再修改（避免不同驱动键名报错）
        $advTargets = @(
            @{ Keyword = "*EEE";             Value = "0"; Label = "Energy-Efficient Ethernet" },
            @{ Keyword = "*FlowControl";     Value = "0"; Label = "Flow Control" }
        )
        foreach ($t in $advTargets) {
            $prop = Get-NetAdapterAdvancedProperty -Name $nicName -RegistryKeyword $t.Keyword -ErrorAction SilentlyContinue
            if ($null -ne $prop) {
                Invoke-Step "关闭 '$nicName' 的 $($t.Label) ($($t.Keyword)=0)" {
                    Set-NetAdapterAdvancedProperty -Name $nicName -RegistryKeyword $t.Keyword -RegistryValue $t.Value -NoRestart | Out-Null
                }
            }
        }
        Write-Host "  [NOTE] 部分网卡高级属性需重启网卡后生效（脚本已加 -NoRestart 避免中断当前远程会话）。" -ForegroundColor DarkYellow
    }
}

# 3. 隔离 Windows 动态端口范围至 49152-65535（IPv4 + IPv6，避开 36000-40999 UDP / 41000-41999 FakeTCP）
if ($IsolateDynamicPorts) {
    Invoke-Step "隔离 IPv4 TCP 动态端口段为 49152-65535" {
        netsh int ipv4 set dynamicport tcp start=49152 num=16384 | Out-Host
    }
    Invoke-Step "隔离 IPv4 UDP 动态端口段为 49152-65535" {
        netsh int ipv4 set dynamicport udp start=49152 num=16384 | Out-Host
    }
    Invoke-Step "隔离 IPv6 TCP 动态端口段为 49152-65535" {
        netsh int ipv6 set dynamicport tcp start=49152 num=16384 | Out-Host
    }
    Invoke-Step "隔离 IPv6 UDP 动态端口段为 49152-65535" {
        netsh int ipv6 set dynamicport udp start=49152 num=16384 | Out-Host
    }
}

# 4. 关闭 Windows 多媒体网络节流限制（可选）
if ($DisableNetworkThrottling) {
    $regPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile"
    Invoke-Step "禁用 Windows NetworkThrottlingIndex（防止多媒体高 PPS 串流被限速）" {
        Set-ItemProperty -Path $regPath -Name "NetworkThrottlingIndex" -Type DWord -Value 0xffffffff
        Set-ItemProperty -Path $regPath -Name "SystemResponsiveness" -Type DWord -Value 0
    }
}

# 5. 输出推荐的 Sunshine 配置片段（严格对齐 docs/03-flow-control-fec-and-streaming.md §6.4）
if ($PrintSunshineConfig) {
    Write-Host "`n=== 推荐 Sunshine 配置 (sunshine.conf) — 防双层 FEC 与突发控制 ===" -ForegroundColor Green
    $sunshineSnippet = @"
fec_percentage = 0
packetsize = $MoonlightPacketSize
nvenc_preset = 1
nvenc_vbv_increase = 0
nvenc_twopass = disabled
nvenc_spatial_aq = disabled
# driver_decides 仅在 Windows + HEVC/AV1 + >=2 NVENC + >=4K + P1~P4 自动开启；2K120 如需强开请改为 enabled
nvenc_split_encode = driver_decides
min_threads = 4
"@
    Write-Host $sunshineSnippet -ForegroundColor White
    Write-Host "  [NOTE] 原版 LizardByte/Sunshine 不支持 nvenc_intra_refresh（Issue #3323 已关闭为 not planned）；" -ForegroundColor DarkYellow
    Write-Host "         其默认采用无限 GOP，配合 nvenc_vbv_increase=0 与底层高可靠 FEC 即可避免丢包触发 IDR 风暴。" -ForegroundColor DarkYellow
    Write-Host "         滚动 Intra-Refresh 仅适用于 Tier 2 自研编码器或 FFmpeg/NVENC SDK 直调场景。" -ForegroundColor DarkYellow
    Write-Host "=================================================================" -ForegroundColor Green
}

# 6. 提醒 ZeroTier local.conf 部署路径与验证步骤
Write-Host "`n[CHECKLIST]" -ForegroundColor Cyan
Write-Host "  1. 将 configs/zerotier-local.conf 复制到: C:\ProgramData\ZeroTier\One\local.conf"
Write-Host "     然后重启服务: Restart-Service ZeroTierOneService"
Write-Host "  2. 验证 MTU 与 ZeroTier 状态:"
Write-Host "     netsh interface ipv4 show subinterfaces"
Write-Host "     zerotier-cli info -j"
Write-Host "     ping -f -l 1252 <对端ZeroTier_IP>   (必须零分片通)"
Write-Host "     ping -f -l 1464 <对端公网IP>        (验证 PPPoE 1492 零分片)"
Write-Host "  3. FakeTCP 警示: Windows 禁止 SOCK_RAW IPPROTO_TCP；推荐 Linux/OpenWrt 网关卸载，"
Write-Host "     单机免驱场景请仅使用纯 UDP 多五元组跳变（WinDivert 可能与反作弊系统冲突）。"
