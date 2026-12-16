"""PPP 帧封装 / 解封装 与异常检测实验包。

对应选题 12：PPP 协议帧同步的 AI 异常检测。
"""

from .crc import FCS_GOOD, fcs16, fcs_bytes
from .frame import (
    FLAG,
    ESC,
    ESC_XOR,
    KNOWN_PROTOCOLS,
    PPPFrame,
    decode_stream,
    protocol_name,
    stuff,
    unstuff,
)

__all__ = [
    "FCS_GOOD",
    "fcs16",
    "fcs_bytes",
    "FLAG",
    "ESC",
    "ESC_XOR",
    "KNOWN_PROTOCOLS",
    "PPPFrame",
    "decode_stream",
    "protocol_name",
    "stuff",
    "unstuff",
]

__version__ = "1.0.0"
