"""HysteriaNet P2P anti-QoS streaming engine (pure Python 3 stdlib)."""

from .protocol import (
    HEADER_SIZE,
    TRAILER_TAG_SIZE,
    FLAG_ANTI_CORRUPT_TAG,
    FLAG_PADDING_PRESENT,
    FLAG_DUAL_SEND_OVERLAP,
    WireType,
    MsgType,
    PacketHeader,
    encode_packet,
    decode_packet,
)
from .fec import (
    FecLevel,
    FEC_LEVELS,
    GF256,
    FecEncoder,
    FecDecoder,
    AdaptiveFecController,
    ReorderFecBuffer,
)
from .qos_sim import (
    FiveTupleStats,
    QoSConfig,
    QoSSimulator,
    DelayedPacketQueue,
)
from .pacer import (
    SubflowState,
    SubflowInfo,
    HybridRateController,
    GCRAPacer,
    SubflowScheduler,
    enable_high_res_timer,
)

__all__ = [
    "HEADER_SIZE",
    "TRAILER_TAG_SIZE",
    "FLAG_ANTI_CORRUPT_TAG",
    "FLAG_PADDING_PRESENT",
    "FLAG_DUAL_SEND_OVERLAP",
    "WireType",
    "MsgType",
    "PacketHeader",
    "encode_packet",
    "decode_packet",
    "FecLevel",
    "FEC_LEVELS",
    "GF256",
    "FecEncoder",
    "FecDecoder",
    "AdaptiveFecController",
    "ReorderFecBuffer",
    "FiveTupleStats",
    "QoSConfig",
    "QoSSimulator",
    "DelayedPacketQueue",
    "SubflowState",
    "SubflowInfo",
    "HybridRateController",
    "GCRAPacer",
    "SubflowScheduler",
    "enable_high_res_timer",
]
