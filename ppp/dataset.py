"""实验数据集：正常帧 + 五类注入缺陷，带真值（family）标注。

数据完全由代码确定性生成（固定种子、固定载荷），不依赖网络或磁盘文件，
便于复现实验与自动评测。
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .anomalies import (
    CLEAN,
    DELIMITER,
    ESCAPE,
    FCS,
    FIELD,
    TRUNCATION,
    Mutation,
    Span,
    delimiter_after_address,
    delimiter_flag_for_escape,
    delimiter_flag_inside,
    delimiter_stray_bytes,
    escape_doubled,
    escape_invalid_value,
    escape_non_special,
    escape_silent_drop,
    escape_truncated,
    fcs_bitflip,
    fcs_corrupt_field,
    fcs_info_byte,
    field_bad_address,
    field_bad_control,
    field_unknown_protocol,
    truncate_closing_flag,
    truncate_mid_frame,
    truncate_too_short,
)
from .frame import PPPFrame


@dataclass(frozen=True)
class Scenario:
    sid: str
    title: str
    family: str
    description: str
    stream: bytes
    spans: tuple[Span, ...] = ()
    expected_codes: tuple[str, ...] = ()
    tricky: bool = False
    note: str = ""

    def to_api(self) -> dict:
        return {
            "id": self.sid,
            "title": self.title,
            "family": self.family,
            "description": self.description,
            "length": len(self.stream),
            "hex": self.stream.hex(),
            "spans": [
                {"start": s.start, "end": s.end, "kind": s.kind, "label": s.label}
                for s in self.spans
            ],
            "expected_codes": list(self.expected_codes),
            "tricky": self.tricky,
            "note": self.note,
        }


BASE_INFO = b"TCP12 PPP payload: ~ } \x11\x13 transparent"


def _clean(
    sid: str,
    title: str,
    description: str,
    stream: bytes,
    expected_codes: tuple[str, ...] = (),
) -> Scenario:
    return Scenario(sid, title, CLEAN, description, stream, (), expected_codes)


def _injected(
    sid: str,
    title: str,
    family: str,
    description: str,
    mutation: Mutation,
    expected_codes: tuple[str, ...],
    tricky: bool = False,
    note: str = "",
) -> Scenario:
    return Scenario(
        sid,
        title,
        family,
        description,
        mutation.stream,
        mutation.spans,
        expected_codes,
        tricky,
        note,
    )


def build_scenarios() -> list[Scenario]:
    text = PPPFrame(protocol=0x0021, info=BASE_INFO)
    binary = bytes(range(0, 32)) + b"~}" + bytes(range(0x20, 0x40))
    lcp = PPPFrame(protocol=0xC021, info=b"\x01\x01\x00\x04")
    empty = PPPFrame(protocol=0x0021, info=b"")
    specials = b"\x7e\x7d\x00\xff" * 4
    longest = bytes(((i * 37) + 11) & 0xFF for i in range(64))

    scenarios: list[Scenario] = [
        _clean(
            "c01",
            "单帧（文本含 ~ } 与控制字符）",
            "IPv4 帧，信息字段包含 0x7E、0x7D、0x11、0x13，发送端必须填充。",
            text.encode(),
        ),
        _clean(
            "c02",
            "两帧 + 空闲定界符",
            "帧间出现连续 0x7E（空闲标志），接收端应忽略空段。",
            text.encode() + lcp.encode(),
        ),
        _clean(
            "c03",
            "两帧共享一个定界符",
            "前一帧的结束标志同时作为后一帧的起始标志。",
            text.encode() + lcp.encode()[1:],
        ),
        _clean(
            "c04",
            "二进制载荷",
            "载荷覆盖 0x00–0x3F 与特殊字符，验证全字节透明传输。",
            PPPFrame(protocol=0x0021, info=binary).encode(),
        ),
        _clean(
            "c05",
            "LCP 控制帧",
            "协议字段 0xC021（LCP），信息字段为 Configure-Request。",
            lcp.encode(),
        ),
        _clean(
            "c06",
            "空信息字段",
            "合法的空载荷帧，FCS 仍应正确。",
            empty.encode(),
        ),
        _clean(
            "c07",
            "三帧混合 + 空闲标志",
            "多条业务流交替，帧间使用空闲标志分隔。",
            text.encode() + lcp.encode() + empty.encode(),
        ),
        _clean(
            "c08",
            "特殊字节重复载荷",
            "载荷为 0x7E 0x7D 0x00 0xFF 的重复，填充逻辑压力测试。",
            PPPFrame(protocol=0x0057, info=specials).encode(),
        ),
        _clean(
            "c09",
            "64 字节伪随机载荷",
            "覆盖更多字节组合，确认不会误报。",
            PPPFrame(protocol=0x0021, info=longest).encode(),
        ),
        _injected(
            "e01",
            "非法转义值",
            ESCAPE,
            "把 ~ 的转义 7D 5E 改成 7D 5F：第二字节不在允许范围。",
            escape_invalid_value(text),
            ("invalid_escape",),
        ),
        _injected(
            "e02",
            "对普通字符多余转义",
            ESCAPE,
            "对 0x61（'a'）错误地发送 7D 61，接收端无法还原。",
            escape_non_special(text),
            ("invalid_escape",),
        ),
        _injected(
            "e03",
            "转义符截断",
            ESCAPE,
            "结束定界符前多出一个 0x7D；0x7D 0x7E 中 0x7E 是标志而非转义字节，转义序列不完整。",
            escape_truncated(text),
            ("truncated_escape",),
        ),
        _injected(
            "e04",
            "重复转义符",
            ESCAPE,
            "把 } 的转义 7D 5D 写成 7D 7D，形成非法转义并吞掉后续字节。",
            escape_doubled(text),
            ("invalid_escape",),
        ),
        _injected(
            "e05",
            "漏转义（隐蔽错误）",
            ESCAPE,
            "0x11 本应写作 7D 31，实际漏掉 0x7D；接收端看到合法字节 0x31。",
            escape_silent_drop(text),
            ("bad_fcs",),
            tricky=True,
            note="字节层无法直接发现，只能由 FCS 暴露，规则会诊断成 FCS 错误。",
        ),
        _injected(
            "d01",
            "帧体中间插入 0x7E",
            DELIMITER,
            "在信息字段中央插入未转义定界符，一帧被拆成两段残帧。",
            delimiter_flag_inside(text),
            ("delimiter_suspect",),
        ),
        _injected(
            "d02",
            "漏填充导致 0x7E 裸露",
            DELIMITER,
            "把 ~ 的填充对 7D 5E 直接替换成 0x7E，接收端提前收帧。",
            delimiter_flag_for_escape(text),
            ("delimiter_suspect",),
        ),
        _injected(
            "d03",
            "地址字节后插入 0x7E",
            DELIMITER,
            "帧头第一个字节后出现定界符，产生 1 字节残帧与错位帧。",
            delimiter_after_address(text),
            ("delimiter_suspect",),
        ),
        _injected(
            "d04",
            "帧外杂散字节",
            DELIMITER,
            "正常帧之前混入 00 AA 55，接收端在定界符之前无法归属。",
            delimiter_stray_bytes(text),
            ("stray_bytes",),
        ),
        _injected(
            "f01",
            "信息字段位翻转",
            FCS,
            "信息字段中间翻转 1 个比特，帧头与转义均合法，仅 FCS 失配。",
            fcs_bitflip(text),
            ("bad_fcs",),
        ),
        _injected(
            "f02",
            "FCS 字段损坏",
            FCS,
            "直接篡改 FCS 的最后一个字节。",
            fcs_corrupt_field(text),
            ("bad_fcs",),
        ),
        _injected(
            "f03",
            "信息字节被改写",
            FCS,
            "一个普通 ASCII 字节 +1，肉眼几乎无法发现。",
            fcs_info_byte(text),
            ("bad_fcs",),
        ),
        _injected(
            "t01",
            "缺少结束定界符",
            TRUNCATION,
            "线缆流在帧尾丢失 0x7E，接收端读不到帧结束。",
            truncate_closing_flag(text),
            ("no_closing_flag",),
        ),
        _injected(
            "t02",
            "帧中途截断",
            TRUNCATION,
            "线缆流被截去一半，接收端只能拿到半个帧体。",
            truncate_mid_frame(text),
            ("no_closing_flag",),
        ),
        _injected(
            "t03",
            "帧体过短",
            TRUNCATION,
            "只剩地址、控制与部分协议字段，不足最小帧长。",
            truncate_too_short(text),
            ("too_short",),
        ),
        _injected(
            "a01",
            "地址字段错误",
            FIELD,
            "地址应为 0xFF，被改成 0x00（同时导致 FCS 失配）。",
            field_bad_address(text),
            ("bad_address",),
        ),
        _injected(
            "a02",
            "控制字段错误",
            FIELD,
            "控制应为 0x03，被改成 0x00（同时导致 FCS 失配）。",
            field_bad_control(text),
            ("bad_control",),
        ),
        _injected(
            "a03",
            "未登记协议字段",
            FIELD,
            "协议字段 0x4243，FCS 正确，但不在实验登记表中。",
            field_unknown_protocol(text),
            ("unknown_protocol",),
        ),
    ]
    return scenarios


SCENARIOS: list[Scenario] = build_scenarios()
SCENARIO_BY_ID = {scenario.sid: scenario for scenario in SCENARIOS}


def get(sid: str) -> Scenario:
    try:
        return SCENARIO_BY_ID[sid]
    except KeyError as exc:
        raise KeyError(f"未知场景: {sid}") from exc


def family_counts() -> dict[str, int]:
    counts = {family: 0 for family in (CLEAN, DELIMITER, ESCAPE, FCS, TRUNCATION, FIELD)}
    for scenario in SCENARIOS:
        counts[scenario.family] += 1
    return counts


__all__ = [
    "Scenario",
    "SCENARIOS",
    "SCENARIO_BY_ID",
    "build_scenarios",
    "get",
    "family_counts",
    "Span",
]
