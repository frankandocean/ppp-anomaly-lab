"""异常注入：在合法的 PPP 线缆字节流中人为制造缺陷。

每个注入函数返回 :class:`Mutation`，其中 ``spans`` 标记被改动字节在
新字节流中的位置，供演示界面高亮。注入类别与选题要求对应：

* 帧定界符错位（delimiter）：帧体中出现未转义的 0x7E，或帧外杂散字节；
* 转义字符错误（escape）：非法转义对、多余/缺失的 0x7D；
* FCS 错误（fcs）：信息字段位翻转、FCS 字段损坏；
* 帧截断（truncation）：缺少结束定界符、帧体不足；
* 字段错误（field）：地址/控制/协议字段非法。
"""

from __future__ import annotations

from dataclasses import dataclass

from .frame import PPPFrame, decode_stream, stuff

CLEAN = "clean"
DELIMITER = "delimiter"
ESCAPE = "escape"
FCS = "fcs"
TRUNCATION = "truncation"
FIELD = "field"

FAMILIES = (CLEAN, DELIMITER, ESCAPE, FCS, TRUNCATION, FIELD)

FAMILY_LABELS = {
    CLEAN: "正常",
    DELIMITER: "帧定界错误",
    ESCAPE: "转义错误",
    FCS: "FCS 校验错",
    TRUNCATION: "帧截断",
    FIELD: "字段错误",
}


@dataclass(frozen=True)
class Span:
    start: int
    end: int
    kind: str
    label: str


@dataclass(frozen=True)
class Mutation:
    stream: bytes
    spans: tuple[Span, ...]


BASE_INFO = b"TCP12 PPP payload: ~ } \x11\x13 transparent"
BASE_FRAME = PPPFrame(protocol=0x0021, info=BASE_INFO)


def _index_of_pair(stream: bytes, pair: bytes, limit: int | None = None) -> int:
    idx = stream.find(pair, 0, limit if limit is not None else len(stream))
    if idx < 0:
        raise ValueError(f"字节流中找不到转义对 {pair.hex()}")
    return idx


def _insert(
    stream: bytes, at: int, payload: bytes, kind: str, label: str
) -> tuple[bytes, tuple[Span, ...]]:
    return stream[:at] + payload + stream[at:], (
        Span(at, at + len(payload), kind, label),
    )


def escape_invalid_value(frame: PPPFrame = BASE_FRAME) -> Mutation:
    """把 ``~`` 的合法转义 7D 5E 改成非法转义 7D 5F。"""
    stream = frame.encode()
    body_prefix = stuff(frame.with_fcs()[:-2])
    idx = _index_of_pair(stream, b"\x7d\x5e", limit=1 + len(body_prefix))
    mutated = stream[:idx] + b"\x7d\x5f" + stream[idx + 2 :]
    return Mutation(mutated, (Span(idx, idx + 2, "escape", "非法转义值 0x7D 0x5F"),))


def escape_non_special(frame: PPPFrame = BASE_FRAME) -> Mutation:
    """对普通字符 'a'（0x61）错误地加了转义前缀：7D 61。"""
    stream = frame.encode()
    at = 1 + len(stuff(frame.with_fcs()[: len(frame.with_fcs()) // 2]))
    return Mutation(*_insert(stream, at, b"\x7d\x61", "escape", "对非特殊字符转义（7D 61）"))


def escape_truncated(frame: PPPFrame = BASE_FRAME) -> Mutation:
    """在结束定界符前留下孤立的 0x7D：0x7E 是标志，转义序列因此不完整。"""
    stream = frame.encode()
    at = len(stream) - 1
    return Mutation(*_insert(stream, at, b"\x7d", "escape", "孤立转义符 0x7D"))


def escape_doubled(frame: PPPFrame = BASE_FRAME) -> Mutation:
    """把 ``}`` 的转义 7D 5D 写成 7D 7D。"""
    stream = frame.encode()
    prefix = stuff(frame.with_fcs()[:-2])
    idx = _index_of_pair(stream, b"\x7d\x5d", limit=1 + len(prefix))
    mutated = stream[:idx] + b"\x7d\x7d" + stream[idx + 2 :]
    return Mutation(mutated, (Span(idx, idx + 2, "escape", "重复转义符 0x7D 0x7D"),))


def escape_silent_drop(frame: PPPFrame = BASE_FRAME) -> Mutation:
    """漏发转义前缀：0x11 本应写作 7D 31，实际直接发出 31。

    接收端看到的仍是合法字节，只能靠 FCS 发现，属于“隐蔽错误”。
    """
    stream = frame.encode()
    prefix = stuff(frame.with_fcs()[:-2])
    idx = _index_of_pair(stream, b"\x7d\x31", limit=1 + len(prefix))
    mutated = stream[:idx] + stream[idx + 1 :]
    return Mutation(mutated, (Span(idx, idx + 1, "escape", "漏转义 0x7D（0x11→0x31）"),))


def delimiter_flag_inside(frame: PPPFrame = BASE_FRAME) -> Mutation:
    """在帧体中间插入一个未转义的 0x7E，接收端会误判帧边界。"""
    stream = frame.encode()
    body = stuff(frame.with_fcs())
    candidates = [
        pos
        for pos in range(1, len(body))
        if body[pos - 1] != 0x7D and body[pos] != 0x7D
    ]
    if not candidates:
        raise ValueError("帧体中没有可插入 0x7E 的安全位置")
    pos = min(candidates, key=lambda p: abs(p - len(body) // 2))
    at = 1 + pos
    return Mutation(*_insert(stream, at, b"\x7e", "delimiter", "帧体内插入定界符 0x7E"))


def delimiter_flag_for_escape(frame: PPPFrame = BASE_FRAME) -> Mutation:
    """发送端漏掉 ``~`` 的填充，直接把 0x7E 写入帧体。"""
    stream = frame.encode()
    prefix = stuff(frame.with_fcs()[:-2])
    idx = _index_of_pair(stream, b"\x7d\x5e", limit=1 + len(prefix))
    mutated = stream[:idx] + b"\x7e" + stream[idx + 2 :]
    return Mutation(mutated, (Span(idx, idx + 1, "delimiter", "未转义的 0x7E 被当作定界符"),))


def delimiter_after_address(frame: PPPFrame = BASE_FRAME) -> Mutation:
    """地址字节后插入 0x7E，产生一个 1 字节的残帧。"""
    stream = frame.encode()
    return Mutation(*_insert(stream, 2, b"\x7e", "delimiter", "地址后插入 0x7E"))


def delimiter_stray_bytes(frame: PPPFrame = BASE_FRAME) -> Mutation:
    """帧外出现前导杂散字节（线路噪声 / 定界错位残留）。"""
    stream = b"\x00\xaa\x55" + frame.encode()
    return Mutation(stream, (Span(0, 3, "delimiter", "帧外杂散字节"),))


def fcs_bitflip(frame: PPPFrame = BASE_FRAME) -> Mutation:
    """信息字段中间翻转 1 个比特，FCS 将失配。"""
    body = bytearray(frame.with_fcs())
    idx = 4 + len(frame.info) // 2
    body[idx] ^= 0x01
    prefix_len = 1 + len(stuff(bytes(body[:idx])))
    stream = bytes((0x7E,)) + stuff(bytes(body)) + bytes((0x7E,))
    return Mutation(stream, (Span(prefix_len, prefix_len + 1, "fcs", "信息字段位翻转"),))


def fcs_corrupt_field(frame: PPPFrame = BASE_FRAME) -> Mutation:
    """直接改坏 FCS 字段的最后一个字节。"""
    body = bytearray(frame.with_fcs())
    body[-1] ^= 0x5A
    stream = bytes((0x7E,)) + stuff(bytes(body)) + bytes((0x7E,))
    return Mutation(
        stream,
        (Span(len(stream) - 2, len(stream) - 1, "fcs", "FCS 字段被篡改"),),
    )


def fcs_info_byte(frame: PPPFrame = BASE_FRAME) -> Mutation:
    """改动信息字段中的一个普通字节（ASCII 字母），FCS 失配。"""
    body = bytearray(frame.with_fcs())
    idx = 4 + len(frame.info) - 1
    body[idx] = (body[idx] + 0x01) & 0xFF
    prefix_len = 1 + len(stuff(bytes(body[:idx])))
    stream = bytes((0x7E,)) + stuff(bytes(body)) + bytes((0x7E,))
    return Mutation(stream, (Span(prefix_len, prefix_len + 1, "fcs", "信息字节被改写"),))


def truncate_closing_flag(frame: PPPFrame = BASE_FRAME) -> Mutation:
    """丢掉结束定界符。"""
    stream = frame.encode()[:-1]
    return Mutation(stream, (Span(len(stream) - 1, len(stream), "truncation", "缺少结束 0x7E"),))


def truncate_mid_frame(frame: PPPFrame = BASE_FRAME) -> Mutation:
    """线缆流在帧中途截止。"""
    stream = frame.encode()
    cut = len(stream) // 2
    stream = stream[:cut]
    return Mutation(stream, (Span(len(stream) - 1, len(stream), "truncation", "帧中途截断"),))


def truncate_too_short(frame: PPPFrame = BASE_FRAME) -> Mutation:
    """帧体只剩 4 字节，不足最小长度。"""
    body = frame.with_fcs()
    stream = bytes((0x7E,)) + stuff(body[:4]) + bytes((0x7E,))
    span = Span(1, len(stream) - 1, "truncation", "帧体不足 6 字节")
    return Mutation(stream, (span,))


def field_bad_address(frame: PPPFrame = BASE_FRAME) -> Mutation:
    body = bytearray(frame.with_fcs())
    body[0] = 0x00
    stream = bytes((0x7E,)) + stuff(bytes(body)) + bytes((0x7E,))
    return Mutation(stream, (Span(1, 2, "field", "地址字段 0x00（应为 0xFF）"),))


def field_bad_control(frame: PPPFrame = BASE_FRAME) -> Mutation:
    body = bytearray(frame.with_fcs())
    body[1] = 0x00
    stream = bytes((0x7E,)) + stuff(bytes(body)) + bytes((0x7E,))
    return Mutation(stream, (Span(2, 3, "field", "控制字段 0x00（应为 0x03）"),))


def field_unknown_protocol(frame: PPPFrame = BASE_FRAME) -> Mutation:
    unknown = PPPFrame(protocol=0x4243, info=frame.info)
    stream = unknown.encode()
    return Mutation(stream, (Span(3, 5, "field", "未登记协议 0x4243"),))


def transparency_demo(payload: bytes) -> tuple[bytes, bytes]:
    """返回 (启用字节填充, 未启用字节填充) 两种线缆流，用于解释填充的必要性。"""
    frame = PPPFrame(protocol=0x0021, info=payload)
    return frame.encode(stuffing=True), frame.encode(stuffing=False)


def describe(stream: bytes) -> list[str]:
    """给终端演示用的简要接收端结论。"""
    report = decode_stream(stream)
    lines = []
    for frame in report.frames:
        if frame.valid:
            lines.append(f"帧#{frame.index} 合法，信息字段 {len(frame.info)} 字节")
        else:
            codes = "、".join(sorted(set(frame.error_codes)))
            lines.append(f"帧#{frame.index} 非法（{codes}）")
    if report.stray:
        lines.append(f"帧外杂散字节 {sum(b - a for a, b in report.stray)} 个")
    if not lines:
        lines.append("未解析出任何帧")
    return lines
