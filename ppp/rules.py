"""基于协议规则的异常检测引擎。

规则引擎只看字节流，依照 PPP 帧格式逐项校验：
定界、帧长、地址/控制/协议字段、转义序列、FCS，并给出字节偏移。
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from .anomalies import DELIMITER, ESCAPE, FCS, FIELD, TRUNCATION, CLEAN
from .frame import (
    ESC,
    KNOWN_PROTOCOLS,
    DecodeIssue,
    DecodedFrame,
    ParseReport,
    decode_stream,
)

ERROR = "error"
WARNING = "warning"

FIELD_CODES = {"bad_address", "bad_control", "unknown_protocol"}
ESCAPE_CODES = {"invalid_escape", "truncated_escape"}
TRUNCATION_CODES = {"no_closing_flag", "too_short"}


@dataclass
class Finding:
    code: str
    severity: str
    offset: int
    length: int
    message: str
    frame_index: int | None = None
    evidence: str = ""

    def to_dict(self) -> dict:
        return {
            "code": self.code,
            "severity": self.severity,
            "offset": self.offset,
            "length": self.length,
            "message": self.message,
            "frame_index": self.frame_index,
            "evidence": self.evidence,
        }


@dataclass
class Detection:
    verdict: str  # clean | suspicious | anomaly
    family: str
    findings: list[Finding] = field(default_factory=list)
    frames: list[DecodedFrame] = field(default_factory=list)
    report: ParseReport | None = None
    elapsed_ms: float = 0.0

    @property
    def detected(self) -> bool:
        return any(finding.severity in (ERROR, WARNING) for finding in self.findings)

    @property
    def codes(self) -> list[str]:
        return sorted({finding.code for finding in self.findings})

    @property
    def error_count(self) -> int:
        return sum(1 for finding in self.findings if finding.severity == ERROR)

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "family": self.family,
            "detected": self.detected,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "codes": self.codes,
            "findings": [finding.to_dict() for finding in self.findings],
            "frames": [
                {
                    "index": frame.index,
                    "start": frame.start,
                    "end": frame.end,
                    "valid": frame.valid,
                    "closed": frame.closed,
                    "address": frame.address,
                    "control": frame.control,
                    "protocol": frame.protocol,
                    "info_len": len(frame.info),
                    "fcs_ok": frame.fcs_ok,
                    "error_codes": frame.error_codes,
                }
                for frame in self.frames
            ],
            "stray": [[start, end] for start, end in (self.report.stray if self.report else [])],
        }


def _hex_context(stream: bytes, offset: int, radius: int = 4) -> str:
    start = max(0, offset - radius)
    end = min(len(stream), offset + radius + 1)
    pieces = []
    for idx in range(start, end):
        token = f"{stream[idx]:02X}"
        if idx == offset:
            pieces.append(f"[{token}]")
        else:
            pieces.append(token)
    prefix = "…" if start > 0 else ""
    suffix = "…" if end < len(stream) else ""
    return prefix + " ".join(pieces) + suffix


def _finding_from_issue(stream: bytes, issue: DecodeIssue) -> Finding:
    return Finding(
        code=issue.code,
        severity=issue.severity,
        offset=max(0, issue.offset),
        length=1,
        message=issue.message,
        frame_index=issue.frame_index,
        evidence=_hex_context(stream, max(0, issue.offset)),
    )


def _delimiter_suspects(frames: list[DecodedFrame]) -> list[Finding]:
    """相邻两帧都非法、且后一帧不像帧头时，怀疑帧体内出现未转义定界符。"""
    findings = []
    for prev, nxt in zip(frames, frames[1:]):
        if prev.valid or nxt.valid:
            continue
        header_broken = nxt.address not in (0xFF, None)
        prev_broken = (prev.fcs_ok is False) or ("too_short" in prev.error_codes)
        if header_broken and prev_broken:
            findings.append(
                Finding(
                    code="delimiter_suspect",
                    severity=ERROR,
                    offset=nxt.start,
                    length=1,
                    message=(
                        "相邻两帧均损坏，后一帧起始字节不是合法帧头，"
                        "疑似帧体内混入了未转义的 0x7E"
                    ),
                    frame_index=nxt.index,
                    evidence="",
                )
            )
    return findings


def analyze(stream: bytes) -> Detection:
    """对任意字节流执行规则检测。"""
    started = time.perf_counter()
    report = decode_stream(stream)

    findings: list[Finding] = []
    for issue in report.issues:
        findings.append(_finding_from_issue(stream, issue))
    for start, end in report.stray:
        length = end - start
        findings.append(
            Finding(
                code="stray_bytes",
                severity=ERROR,
                offset=start,
                length=length,
                message=f"帧外出现 {length} 个杂散字节（缺少定界或线路噪声）",
                evidence=_hex_context(stream, start, radius=2),
            )
        )

    findings.extend(_delimiter_suspects(report.frames))
    for finding in findings:
        if not finding.evidence:
            finding.evidence = _hex_context(stream, finding.offset)
    findings.sort(key=lambda f: (f.offset, f.code))
    # 同偏移的定界诊断优先展示
    findings.sort(key=lambda f: (f.offset, 0 if f.code == "delimiter_suspect" else 1))

    codes = {finding.code for finding in findings}
    family = _diagnose(codes)

    if any(finding.severity == ERROR for finding in findings):
        verdict = "anomaly"
    elif findings:
        verdict = "suspicious"
    else:
        verdict = "clean"

    elapsed = (time.perf_counter() - started) * 1000
    return Detection(
        verdict=verdict,
        family=family,
        findings=findings,
        frames=report.frames,
        report=report,
        elapsed_ms=elapsed,
    )


def _diagnose(codes: set[str]) -> str:
    if codes & ESCAPE_CODES:
        return ESCAPE
    if "delimiter_suspect" in codes or "stray_bytes" in codes:
        return DELIMITER
    if codes & TRUNCATION_CODES:
        return TRUNCATION
    if codes & FIELD_CODES:
        return FIELD
    if "bad_fcs" in codes:
        return FCS
    if codes:
        return FIELD
    return CLEAN


# 便于外部引用
__all__ = ["ERROR", "WARNING", "Detection", "Finding", "analyze", "KNOWN_PROTOCOLS", "ESC"]
