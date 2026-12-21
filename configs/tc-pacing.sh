#!/usr/bin/env bash
# HysteriaNet — Linux / OpenWrt tc Pacing、Anti-Bufferbloat 与 ZeroTier MTU 脚本
# 严格对齐 docs/02-anti-qos-and-transport.md 与 docs/03-flow-control-fec-and-streaming.md：
#   - 用户态 GCRA Pacer 负责逐包微秒级整形（burst <= 2~3 包）
#   - 本脚本在物理出口配置 fq 或 cake 兜底抗缓冲膨胀，严禁再套用极严小突发 tbf 双重排队
#   - 强制锁定 ZeroTier 虚拟网卡 MTU = 1280 B，彻底消除默认 2800 MTU 分片陷阱
#
# 用法示例：
#   sudo ./tc-pacing.sh --iface pppoe-wan --mode cake --uplink 90mbit --zt-iface zt0
#   sudo ./tc-pacing.sh --iface eth0 --mode fq --maxrate 15mbit --zt-iface zt0 --dscp
#   sudo ./tc-pacing.sh --iface pppoe-wan --status
#   sudo ./tc-pacing.sh --iface pppoe-wan --reset
#   sudo ./tc-pacing.sh --iface pppoe-wan --mode cake --uplink 90mbit --dry-run

set -euo pipefail

IFACE=""
MODE="fq"             # fq | cake
UPLINK_MBIT=""        # 例如 90mbit（cake 必填；请设为实测上行带宽的 92%~95%）
MAXRATE=""            # fq 可选单流 (per-flow) 限速上限（如 15mbit/11mbit）；非全局上限！全局整形请用 --mode cake --uplink
ZT_IFACE=""           # 可选：指定 ZeroTier 接口名（如 ztXXXXXXXX），自动设 MTU 1280
ZT_MTU="1280"
CAKE_OVERHEAD="pppoe-ptm"
CAKE_RTT="30ms"
ENABLE_DSCP="0"
ACTION="apply"        # apply | status | reset
DRY_RUN="0"

usage() {
    sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
    exit 1
}

run_cmd() {
    if [[ "$DRY_RUN" == "1" ]]; then
        echo "[DRY-RUN] $*"
    else
        "$@"
    fi
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --iface)        IFACE="$2"; shift 2 ;;
        --mode)         MODE="$2"; shift 2 ;;
        --uplink)       UPLINK_MBIT="$2"; shift 2 ;;
        --maxrate)      MAXRATE="$2"; shift 2 ;;
        --zt-iface)     ZT_IFACE="$2"; shift 2 ;;
        --zt-mtu)       ZT_MTU="$2"; shift 2 ;;
        --overhead)     CAKE_OVERHEAD="$2"; shift 2 ;;
        --rtt)          CAKE_RTT="$2"; shift 2 ;;
        --dscp)         ENABLE_DSCP="1"; shift ;;
        --status)       ACTION="status"; shift ;;
        --reset)        ACTION="reset"; shift ;;
        --dry-run)      DRY_RUN="1"; shift ;;
        -h|--help)      usage ;;
        *) echo "未知参数: $1" >&2; usage ;;
    esac
done

if [[ -z "$IFACE" ]]; then
    echo "错误: 必须通过 --iface 指定出口网卡名（如 pppoe-wan / eth0）。" >&2
    exit 1
fi

if [[ "$ACTION" == "status" ]]; then
    echo "=== tc qdisc ($IFACE) ==="
    tc -s qdisc show dev "$IFACE"
    if [[ -n "$ZT_IFACE" ]]; then
        echo "=== ip link ($ZT_IFACE) ==="
        ip link show dev "$ZT_IFACE"
    fi
    exit 0
fi

if [[ "$DRY_RUN" == "0" && "$EUID" -ne 0 ]]; then
    echo "错误: 请使用 root/sudo 执行（或附加 --dry-run 预览命令）。" >&2
    exit 1
fi

if [[ "$ACTION" == "reset" ]]; then
    run_cmd tc qdisc del dev "$IFACE" root || true
    if command -v nft >/dev/null 2>&1; then
        run_cmd nft delete table inet hysterianet_dscp || true
    fi
    echo "已重置 $IFACE 的 tc root qdisc 与 DSCP 标记表。"
    exit 0
fi

# 1. 清理旧 root qdisc 并部署 fq 或 cake
run_cmd tc qdisc del dev "$IFACE" root 2>/dev/null || true

case "$MODE" in
    fq)
        FQ_ARGS=(
            limit 10000
            flow_limit 200
            buckets 1024
            quantum 1514
            initial_quantum 15140
            orphan_mask 1023
            pacing
        )
        # 注：man tc-fq 中 maxrate 为单流 (per-flow) 速率上限（如 15mbit/11mbit），并非整卡全局上限；
        #     如需整卡上行带宽整形以对抗宽带 Bufferbloat，请使用 --mode cake --uplink <速率>
        if [[ -n "$MAXRATE" ]]; then
            FQ_ARGS+=(maxrate "$MAXRATE")
        fi
        echo "在 $IFACE 上启用 sch_fq pacing（适配用户态 GCRA + SO_TXTIME）..."
        run_cmd tc qdisc add dev "$IFACE" root fq "${FQ_ARGS[@]}"
        ;;
    cake)
        if [[ -z "$UPLINK_MBIT" ]]; then
            echo "错误: --mode cake 必须指定 --uplink（例如 --uplink 90mbit，设为实测上行的 92%~95%）。" >&2
            exit 1
        fi
        echo "在 $IFACE 上启用 sch_cake（diffserv4 抗 Bufferbloat，带宽上限 ${UPLINK_MBIT}）..."
        run_cmd tc qdisc add dev "$IFACE" root cake \
            bandwidth "$UPLINK_MBIT" \
            diffserv4 \
            nat \
            dual-srchost \
            wash \
            ack-filter \
            "$CAKE_OVERHEAD" \
            rtt "$CAKE_RTT"
        ;;
    *)
        echo "错误: 不支持的 --mode '$MODE'（仅支持 fq 或 cake）。" >&2
        exit 1
        ;;
esac

# 2. 可选：nftables DSCP 差异化标记（与 cake diffserv4 配合）
#    - 注意：cake diffserv4 中 Video tin (AF41) 的保证优先级阈值占总带宽 50%（如 --uplink 90mbit 时约 45 Mbps）；
#      超出部分在链路空闲时仍可借用至 90mbit，仅在存在高并发竞争流量时回落优先级
#    - 键鼠/控制/VPS 信令小包 (<=256B IPv4 / <=276B IPv6) -> EF (46) 进入 Voice 最高优先级队列
#    - HysteriaNet 视频多五元组池 (UDP 36000-40999, FakeTCP 41000-41999) -> AF41 (34) 进入 Video 队列
if [[ "$ENABLE_DSCP" == "1" ]]; then
    if command -v nft >/dev/null 2>&1; then
        echo "配置 nftables DSCP 标记表 inet hysterianet_dscp..."
        if [[ "$DRY_RUN" == "1" ]]; then
            echo "[DRY-RUN] nft add table inet hysterianet_dscp (+ EF for <=256B UDP/FakeTCP control, AF41 for 36000-41999)"
        else
            nft delete table inet hysterianet_dscp 2>/dev/null || true
            nft -f - <<EOF
table inet hysterianet_dscp {
    chain postrouting {
        type filter hook postrouting priority mangle; policy accept;
        oifname "$IFACE" udp sport 36000-40999 ip length <= 256 ip dscp set ef
        oifname "$IFACE" udp sport 36000-40999 ip length > 256 ip dscp set af41
        oifname "$IFACE" tcp sport 41000-41999 ip length <= 256 ip dscp set ef
        oifname "$IFACE" tcp sport 41000-41999 ip length > 256 ip dscp set af41
        oifname "$IFACE" udp sport 36000-40999 meta nfproto ipv6 meta length <= 276 ip6 dscp set ef
        oifname "$IFACE" udp sport 36000-40999 meta nfproto ipv6 meta length > 276 ip6 dscp set af41
        oifname "$IFACE" tcp sport 41000-41999 meta nfproto ipv6 meta length <= 276 ip6 dscp set ef
        oifname "$IFACE" tcp sport 41000-41999 meta nfproto ipv6 meta length > 276 ip6 dscp set af41
    }
}
EOF
        fi
    else
        echo "警告: 未检测到 nft 命令，跳过 --dscp 标记。" >&2
    fi
fi

# 3. 锁定 ZeroTier 虚拟网卡 MTU = 1280 B（破解默认 2800 MTU 分片陷阱）
if [[ -n "$ZT_IFACE" ]]; then
    echo "锁定 ZeroTier 接口 $ZT_IFACE MTU = $ZT_MTU ..."
    run_cmd ip link set dev "$ZT_IFACE" mtu "$ZT_MTU"
else
    echo "提示: 可使用 --zt-iface ztXXXX 自动将 ZeroTier 虚拟网卡 MTU 锁定为 ${ZT_MTU} B。"
fi

echo "完成。请执行以下 PMTU 零分片验证："
echo "  内层 ZeroTier 1280B: ping -M do -s 1252 <对端ZT_IP>"
echo "  外层 PPPoE    1492B: ping -M do -s 1464 <对端公网IP>"
echo "  查看队列状态       : $0 --iface $IFACE --status"
