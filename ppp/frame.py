"""PPP 帧格式（RFC 1661 / RFC 1662）与字节填充、流式解封装。

帧格式（本实验采用未压缩的固定两字节协议字段模型）::

    +------+---------+---------+----------+-----------------+--------+------+
    | Flag | Address | Control | Protocol | Information     | FCS    | Flag |
    | 0x7E |  0xFF   |  0x03   |  2 bytes | 0 .. 1500 bytes | 2 bytes| 0x7E |
    +------+---------+---------+----------+-----------------+--------+------+

定界符 0x7E 不能出现在帧体内部，因此发送端对 0x7E、0x7D 以及小于 0x20 的
控制字符做字节填充（转义）：先发 0x7D，再发 ``byte ^ 0x20``。
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .crc import FCS_GOOD, fcs16

FLAG = 0x7E
ESC = 0x7D
ESC_XOR = 0x20

#: 最小合法帧体：Address(1) + Control(1) + Protocol(2) + FCS(2)
MIN_BODY = 6
MAX_INFO = 1500  # 本实验采用的 MRU 上限

#: 常见 PPP 协议字段取值（RFC 1661 / IANA PPP-parameters）
KNOWN_PROTOCOLS: dict[int, str] = {
    0x0021: "IPv4",
    0x0057: "IPv6",
    0xC021: "LCP",
    0x8021: "IPCP",
    0xC023: "PAP",
    0xC223: "CHAP",
    0x002B: "IPX",
}


def protocol_name(protocol: int) -> str:
    return KNOWN_PROTOCOLS.get(protocol, f"0x{protocol:04X}")


def needs_escape(octet: int) -> bool:
    return octet < 0x20 or octet in (FLAG, ESC)


def valid_escape_second(octet: int) -> bool:
    """0x7D 之后的字节是否构成合法转义（0x20..0x3F 或 0x5D/0x5E）。"""
    return 0x20 <= octet <= 0x3F or octet in (0x5D, 0x5E)


def stuff(data: bytes) -> bytes:
    """字节填充：0x7E -> 7D 5E，0x7D -> 7D 5D，<0x20 -> 7D (b^0x20)。"""
    out = bytearray()
    for octet in data:
        if needs_escape(octet):
            out.extend((ESC, octet ^ ESC_XOR))
        else:
            out.append(octet)
    return bytes(out)


@dataclass(frozen=True)
class UnstuffIssue:
    offset: int
    code: str
    message: str


def unstuff(data: bytes) -> tuple[bytes, list[UnstuffIssue]]:
    """解开字节填充；不合法转义会被记录并尽力恢复（把 0x7D 当作数据）。"""
    out = bytearray()
    issues: list[UnstuffIssue] = []
    i = 0
    while i < len(data):
        octet = data[i]
        if octet != ESC:
            out.append(octet)
            i += 1
            continue
        if i + 1 >= len(data):
            issues.append(UnstuffIssue(i, "truncated_escape", "转义符 0x7D 之后缺少字节"))
            out.append(octet)
            break
        nxt = data[i + 1]
        if valid_escape_second(nxt):
            out.append(nxt ^ ESC_XOR)
            i += 2
        else:
            issues.append(
                UnstuffIssue(i, "invalid_escape", f"0x7D 0x{nxt:02X} 不是合法的转义序列")
            )
            out.append(octet)
            i += 1
    return bytes(out), issues


@dataclass(frozen=True)
class PPPFrame:
    """一个逻辑 PPP 帧（未填充、未加定界符）。"""

    protocol: int
    info: bytes = b""
    address: int = 0xFF
    control: int = 0x03

    def __post_init__(self) -> None:
        if not 0 <= self.protocol <= 0xFFFF:
            raise ValueError(f"协议字段越界: {self.protocol!r}")
        if not 0 <= self.address <= 0xFF:
            raise ValueError(f"地址字段越界: {self.address!r}")
        if not 0 <= self.control <= 0xFF:
            raise ValueError(f"控制字段越界: {self.control!r}")
        if len(self.info) > MAX_INFO:
            raise ValueError(f"信息字段超过 MRU({MAX_INFO}): {len(self.info)} 字节")
        if not isinstance(self.info, bytes):
            raise TypeError("info 必须是 bytes")

    @property
    def body(self) -> bytes:
        """Address + Control + Protocol + Information（FCS 之前的内容）。"""
        return bytes((self.address, self.control)) + self.protocol.to_bytes(2, "big") + self.info

    @property
    def fcs(self) -> int:
        """本帧 FCS 字段的数值（小端写入线上的两个字节）。"""
        body = self.body
        return int.from_bytes((fcs16(body) ^ 0xFFFF).to_bytes(2, "little"), "little")

    def with_fcs(self) -> bytes:
        """帧体 + FCS（未填充、无定界符）。"""
        return self.body + self.fcs.to_bytes(2, "little")

    def encode(self, stuffing: bool = True) -> bytes:
        """完整线缆字节流：Flag + [填充后的帧体+FCS] + Flag。"""
        payload = stuff(self.with_fcs()) if stuffing else self.with_fcs()
        return bytes((FLAG,)) + payload + bytes((FLAG,))


@dataclass
class DecodeIssue:
    code: str
    offset: int
    message: str
    severity: str = "error"
    frame_index: int | None = None


@dataclass
class DecodedFrame:
    """流式解析得到的一个候选帧（可能非法）。"""

    index: int
    start: int
    end: int
    raw: bytes
    unescaped: bytes
    offsets: tuple[int, ...]
    closed: bool
    address: int | None = None
    control: int | None = None
    protocol: int | None = None
    info: bytes = b""
    fcs_received: int | None = None
    fcs_expected: int | None = None
    fcs_ok: bool | None = None
    issues: list[DecodeIssue] = field(default_factory=list)

    @property
    def valid(self) -> bool:
        return not any(issue.severity == "error" for issue in self.issues)

    @property
    def error_codes(self) -> list[str]:
        return [issue.code for issue in self.issues if issue.severity == "error"]

    def field_offset(self, index: int) -> int | None:
        if 0 <= index < len(self.offsets):
            return self.offsets[index]
        return None


@dataclass
class ParseReport:
    stream: bytes
    frames: list[DecodedFrame] = field(default_factory=list)
    stray: list[tuple[int, int]] = field(default_factory=list)
    issues: list[DecodeIssue] = field(default_factory=list)

    @property
    def has_errors(self) -> bool:
        return any(issue.severity == "error" for issue in self.issues)

    @property
    def valid_frames(self) -> list[DecodedFrame]:
        return [frame for frame in self.frames if frame.valid]


def _close_frame(
    stream: bytes,
    frames: list[DecodedFrame],
    issues: list[DecodeIssue],
    seg: bytearray,
    mapping: list[int],
    seg_issues: list[DecodeIssue],
    index: int,
    start: int,
    end: int,
    closed: bool,
) -> None:
    raw = stream[start + 1 : end]
    if not raw and not seg_issues:
        return  # 连续定界符 / 空闲标志，合法
    unescaped = bytes(seg)
    offsets = tuple(mapping)
    frame = DecodedFrame(
        index=index,
        start=start,
        end=end,
        raw=raw,
        unescaped=unescaped,
        offsets=offsets,
        closed=closed,
    )
    frame.issues.extend(seg_issues)
    if not closed:
        frame.issues.append(
            DecodeIssue("no_closing_flag", start, "帧未以 0x7E 结束（流在帧中途终止）")
        )
    if len(unescaped) < MIN_BODY:
        frame.issues.append(
            DecodeIssue(
                "too_short",
                start + 1,
                f"帧体仅 {len(unescaped)} 字节，至少需要 {MIN_BODY} 字节"
                "（地址+控制+协议+FCS）",
            )
        )
    else:
        frame.address = unescaped[0]
        frame.control = unescaped[1]
        frame.protocol = int.from_bytes(unescaped[2:4], "big")
        frame.info = unescaped[4:-2]
        frame.fcs_received = int.from_bytes(unescaped[-2:], "little")
        frame.fcs_expected = int.from_bytes(
            (fcs16(unescaped[:-2]) ^ 0xFFFF).to_bytes(2, "little"), "little"
        )
        frame.fcs_ok = fcs16(unescaped) == FCS_GOOD
        if frame.address != 0xFF:
            frame.issues.append(
                DecodeIssue(
                    "bad_address",
                    offsets[0],
                    f"地址字段应为 0xFF，实际 0x{frame.address:02X}",
                )
            )
        if frame.control != 0x03:
            frame.issues.append(
                DecodeIssue(
                    "bad_control",
                    offsets[1],
                    f"控制字段应为 0x03（未编号信息），实际 0x{frame.control:02X}",
                )
            )
        if frame.protocol not in KNOWN_PROTOCOLS:
            frame.issues.append(
                DecodeIssue(
                    "unknown_protocol",
                    offsets[2],
                    f"未知协议字段 0x{frame.protocol:04X}（本实验未登记）",
                    severity="warning",
                )
            )
        if not frame.fcs_ok:
            frame.issues.append(
                DecodeIssue(
                    "bad_fcs",
                    offsets[-2],
                    f"FCS 校验失败：接收 0x{frame.fcs_received:04X}，"
                    f"应为 0x{frame.fcs_expected:04X}",
                )
            )
        if len(frame.info) > MAX_INFO:
            frame.issues.append(
                DecodeIssue(
                    "oversized_frame",
                    offsets[4],
                    f"信息字段 {len(frame.info)} 字节超过 MRU({MAX_INFO})",
                    severity="warning",
                )
            )
    for issue in frame.issues:
        issue.frame_index = index
    frames.append(frame)
    issues.extend(frame.issues)


def decode_stream(stream: bytes) -> ParseReport:
    """从任意字节流中按 0x7E 定界，逐个解析 PPP 帧。

    解析过程保留每个未填充字节在线缆流中的偏移，便于异常定位。
    """
    stream = bytes(stream)
    report = ParseReport(stream=stream)
    n = len(stream)
    i = 0
    in_frame = False
    start = 0
    seg = bytearray()
    mapping: list[int] = []
    seg_issues: list[DecodeIssue] = []
    index = 0

    while i < n:
        octet = stream[i]
        if not in_frame:
            if octet == FLAG:
                in_frame = True
                start = i
                seg = bytearray()
                mapping = []
                seg_issues = []
                i += 1
                continue
            j = i
            while j < n and stream[j] != FLAG:
                j += 1
            report.stray.append((i, j))
            i = j
            continue

        if octet == FLAG:
            _close_frame(
                stream,
                report.frames,
                report.issues,
                seg,
                mapping,
                seg_issues,
                index,
                start,
                i,
                True,
            )
            if report.frames and report.frames[-1].index == index:
                index += 1
            # 该定界符同时开启下一帧（HDLC 标志共享）；连续标志会形成空段。
            start = i
            seg = bytearray()
            mapping = []
            seg_issues = []
            i += 1
            continue

        if octet == ESC:
            if i + 1 >= n:
                seg_issues.append(
                    DecodeIssue("truncated_escape", i, "转义符 0x7D 之后缺少字节")
                )
                seg.append(octet)
                mapping.append(i)
                i += 1
                continue
            nxt = stream[i + 1]
            if nxt == FLAG:
                # 0x7E 是帧边界，不能作为转义序列的第二个字节：
                # 该转义对残缺，帧在此处关闭。
                seg_issues.append(
                    DecodeIssue(
                        "truncated_escape",
                        i,
                        "转义符 0x7D 紧邻定界符，转义序列不完整",
                    )
                )
                seg.append(octet)
                mapping.append(i)
                i += 1
                continue
            if valid_escape_second(nxt):
                seg.append(nxt ^ ESC_XOR)
                mapping.append(i)
                i += 2
            else:
                seg_issues.append(
                    DecodeIssue(
                        "invalid_escape",
                        i,
                        f"0x7D 0x{nxt:02X} 不是合法的转义序列",
                    )
                )
                seg.append(octet)
                mapping.append(i)
                i += 1
            continue

        seg.append(octet)
        mapping.append(i)
        i += 1

    if in_frame:
        _close_frame(
            stream,
            report.frames,
            report.issues,
            seg,
            mapping,
            seg_issues,
            index,
            start,
            n,
            False,
        )

    return report
