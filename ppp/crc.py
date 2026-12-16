"""PPP FCS：CRC-16-CCITT（RFC 1662 附录 C，反射实现）。

发送端：对 Address/Control/Protocol/Information 计算 CRC，取反后按低字节
在前写入 FCS 字段；接收端对整帧（含 FCS）再算一遍，结果应为 0xF0B8。
"""

FCS_GOOD = 0xF0B8


def fcs16(data: bytes, fcs: int = 0xFFFF) -> int:
    """按 RFC 1662 逐字节计算 CRC-16-CCITT（多项式 0x8408，初值 0xFFFF）。"""
    for octet in data:
        fcs ^= octet
        for _ in range(8):
            if fcs & 1:
                fcs = (fcs >> 1) ^ 0x8408
            else:
                fcs >>= 1
    return fcs & 0xFFFF


def fcs_bytes(data: bytes) -> bytes:
    """返回应追加到 data 之后的 2 字节 FCS（取反，低字节在前）。"""
    return (fcs16(data) ^ 0xFFFF).to_bytes(2, "little")
