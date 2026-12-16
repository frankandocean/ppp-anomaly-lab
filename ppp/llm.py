"""LLM 异常分析器（LongCat-Flash-Lite / 任意 OpenAI 兼容端点）。

实验要求用免费 LLM 分析异常字节模式。默认指向 LongCat API 平台的
``https://api.longcat.chat/openai/v1``，模型 ``LongCat-Flash-Lite``；
只要把基址、模型、密钥换成任意 OpenAI 兼容服务即可直接复用。

未配置 API Key 时启用 :class:`OfflineSimulator`：它只根据字节模式推理
（不做 CRC），用于离线演示和对照，输出会明确标注 ``simulated=True``，
不能当作真实模型结论。
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .anomalies import CLEAN, DELIMITER, ESCAPE, FCS, FIELD, TRUNCATION
from .frame import FLAG, KNOWN_PROTOCOLS, unstuff

DEFAULT_BASE_URL = "https://api.longcat.chat/openai/v1"
DEFAULT_MODEL = "LongCat-Flash-Lite"
CACHE_PATH = Path(__file__).resolve().parent.parent / "artifacts" / "llm_cache.json"

VERDICTS = ("clean", "anomaly", "unknown")
FAMILIES = (CLEAN, DELIMITER, ESCAPE, FCS, TRUNCATION, FIELD, "unknown")


class LLMError(RuntimeError):
    """LLM 调用或响应解析失败。"""


@dataclass(frozen=True)
class LLMConfig:
    base_url: str = DEFAULT_BASE_URL
    model: str = DEFAULT_MODEL
    api_key: str = ""
    timeout: float = 60.0
    mode: str = "auto"  # auto | live | offline

    @classmethod
    def from_env(cls) -> "LLMConfig":
        base = os.environ.get("PPP_LLM_BASE_URL", DEFAULT_BASE_URL).rstrip("/")
        model = os.environ.get("PPP_LLM_MODEL", DEFAULT_MODEL)
        key = (
            os.environ.get("PPP_LLM_API_KEY")
            or os.environ.get("LONGCAT_API_KEY")
            or ""
        ).strip()
        mode = os.environ.get("PPP_LLM_MODE", "auto").strip().lower()
        if mode not in ("auto", "live", "offline"):
            mode = "auto"
        try:
            timeout = float(os.environ.get("PPP_LLM_TIMEOUT", "60"))
        except ValueError:
            timeout = 60.0
        return cls(base_url=base, model=model, api_key=key, timeout=timeout, mode=mode)

    @property
    def live(self) -> bool:
        if self.mode == "offline":
            return False
        return bool(self.api_key)

    @property
    def provider(self) -> str:
        host = self.base_url.split("/")[2] if "://" in self.base_url else self.base_url
        return "LongCat" if "longcat" in host else host


@dataclass
class Analysis:
    verdict: str
    family: str
    confidence: float
    explanation: str
    evidence: list[dict[str, Any]] = field(default_factory=list)
    checks: str = ""
    model: str = ""
    latency_ms: float = 0.0
    simulated: bool = False
    error: str = ""
    raw: str = ""
    usage: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "family": self.family,
            "confidence": round(self.confidence, 3),
            "explanation": self.explanation,
            "evidence": self.evidence,
            "checks": self.checks,
            "model": self.model,
            "latency_ms": round(self.latency_ms, 1),
            "simulated": self.simulated,
            "error": self.error,
            "usage": self.usage,
        }


SYSTEM_PROMPT = (
    "你是网络协议分析助手。你只根据用户提供的 PPP 字节流做判断，"
    "并严格输出一个 JSON 对象，不要输出 Markdown 代码块。"
)


def hexdump(stream: bytes, width: int = 16) -> str:
    lines = []
    for offset in range(0, len(stream), width):
        chunk = stream[offset : offset + width]
        hex_part = " ".join(f"{byte:02X}" for byte in chunk)
        lines.append(f"{offset:04X}  {hex_part}")
    return "\n".join(lines)


def build_prompt(stream: bytes) -> str:
    return f"""任务：分析一段 PPP（类 HDLC）帧同步字节流，判断是否被注入异常，并给出异常类别。

背景：
- 帧格式：7E | FF 03 | 协议(2B) | 信息字段 | FCS(2B) | 7E
- 发送端对 0x7E、0x7D 和小于 0x20 的字节做填充：7E→7D 5E，7D→7D 5D，其余控制字符→7D (b^0x20)
- FCS 为 CRC-16-CCITT；接收端对整帧（含 FCS）计算，正确时应得到残差 0xF0B8
- 异常类别：delimiter=定界符错位，escape=转义错误，fcs=FCS 校验错，truncation=帧截断，field=地址/控制/协议字段非法

字节流（十六进制，左侧为字节偏移）：
{hexdump(stream)}

要求：
1. 只根据给出的字节推断，不要虚构 CRC 计算结果；如果不能验证 FCS，请在 checks 中明确说明。
2. evidence 中的 offset 是字节偏移，尽量给出具体字节。
3. 返回严格 JSON，格式如下：
{{"verdict":"clean 或 anomaly","family":"clean|delimiter|escape|fcs|truncation|field|unknown","confidence":0.0到1.0,"evidence":[{{"offset":0,"bytes":"7D 5F","why":"..."}}],"checks":"逐项检查说明","explanation":"一句话结论"}}
"""


def _extract_json(text: str) -> dict:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.strip("`")
        if cleaned.lower().startswith("json"):
            cleaned = cleaned[4:]
    try:
        data = json.loads(cleaned)
    except json.JSONDecodeError:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start < 0 or end <= start:
            raise LLMError(f"响应不是合法 JSON：{text[:200]!r}") from None
        try:
            data = json.loads(cleaned[start : end + 1])
        except json.JSONDecodeError as exc:
            raise LLMError(f"响应 JSON 解析失败：{exc}") from exc
    if not isinstance(data, dict):
        raise LLMError("响应 JSON 顶层不是对象")
    return data


def _normalise(data: dict) -> dict:
    verdict = str(data.get("verdict", "unknown")).strip().lower()
    if verdict not in VERDICTS:
        verdict = "unknown"
    family = str(data.get("family", "unknown")).strip().lower()
    if family not in FAMILIES:
        family = "unknown"
    try:
        confidence = float(data.get("confidence", 0.0))
    except (TypeError, ValueError):
        confidence = 0.0
    confidence = max(0.0, min(1.0, confidence))
    evidence = data.get("evidence") or []
    if not isinstance(evidence, list):
        evidence = [{"why": str(evidence)}]
    clean_evidence = []
    for item in evidence[:6]:
        if isinstance(item, dict):
            clean_evidence.append(
                {
                    "offset": item.get("offset"),
                    "bytes": str(item.get("bytes", "")),
                    "why": str(item.get("why", "")),
                }
            )
        else:
            clean_evidence.append({"offset": None, "bytes": "", "why": str(item)})
    return {
        "verdict": verdict,
        "family": family,
        "confidence": confidence,
        "evidence": clean_evidence,
        "checks": str(data.get("checks", ""))[:2000],
        "explanation": str(data.get("explanation", ""))[:600],
    }


def _cache_key(model: str, stream: bytes) -> str:
    digest = hashlib.sha256(stream).hexdigest()
    return f"{model}:{digest}"


def _load_cache() -> dict:
    if not CACHE_PATH.exists():
        return {}
    try:
        with CACHE_PATH.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _save_cache(cache: dict) -> None:
    CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = CACHE_PATH.with_suffix(".tmp")
    with tmp.open("w", encoding="utf-8") as handle:
        json.dump(cache, handle, ensure_ascii=False, indent=2)
    tmp.replace(CACHE_PATH)


class LiveAnalyzer:
    """调用 OpenAI 兼容的 chat/completions 接口。"""

    def __init__(self, config: LLMConfig) -> None:
        self.config = config

    def _post(self, payload: dict) -> dict:
        url = f"{self.config.base_url}/chat/completions"
        request = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.config.api_key}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.config.timeout) as response:
                body = response.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:500]
            raise LLMError(f"HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise LLMError(f"网络错误：{exc.reason}") from exc
        try:
            return json.loads(body)
        except json.JSONDecodeError as exc:
            raise LLMError(f"接口返回非 JSON：{body[:200]!r}") from exc

    def analyze(self, stream: bytes, use_cache: bool = True) -> Analysis:
        key = _cache_key(self.config.model, stream)
        if use_cache:
            cached = _load_cache().get(key)
            if cached:
                return Analysis(**{**cached, "latency_ms": 0.0})

        started = time.perf_counter()
        payload = {
            "model": self.config.model,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": build_prompt(stream)},
            ],
            "temperature": 0.0,
            "max_tokens": 900,
        }
        body = self._post(payload)
        latency = (time.perf_counter() - started) * 1000
        try:
            content = body["choices"][0]["message"]["content"]
            usage = body.get("usage") or {}
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMError(f"响应结构异常：{json.dumps(body)[:300]}") from exc
        if not isinstance(content, str):
            raise LLMError("响应 content 不是字符串")
        normalised = _normalise(_extract_json(content))
        analysis = Analysis(
            **normalised,
            model=self.config.model,
            latency_ms=latency,
            simulated=False,
            raw=content,
            usage=usage if isinstance(usage, dict) else {},
        )
        if use_cache:
            cache = _load_cache()
            cache[key] = {
                "verdict": analysis.verdict,
                "family": analysis.family,
                "confidence": analysis.confidence,
                "explanation": analysis.explanation,
                "evidence": analysis.evidence,
                "checks": analysis.checks,
                "model": analysis.model,
                "simulated": False,
                "usage": analysis.usage,
                "raw": analysis.raw,
            }
            _save_cache(cache)
        return analysis


class OfflineSimulator:
    """离线字节模式分析器：只做结构性模式推理，不计算 FCS。

    它用于没有 API Key 的演示环境。因为不验证 CRC，纯字节模式无法发现
    “帧头完全合法、仅 FCS 失配”的异常，这一局限会在报告和界面中标注。
    """

    model = "offline-sim"

    def analyze(self, stream: bytes, use_cache: bool = True) -> Analysis:
        started = time.perf_counter()
        result = self._reason(stream)
        result.latency_ms = (time.perf_counter() - started) * 1000
        return result

    def _reason(self, stream: bytes) -> Analysis:
        evidence: list[dict[str, Any]] = []
        checks: list[str] = [
            "按 0x7E 把字节流切分为帧段，检查每段长度与帧头（FF 03）",
            "逐段扫描 0x7D 转义对，确认没有非法或残缺转义",
            "校验地址、控制与协议字段是否在已知集合内",
            "未计算 FCS：字节模式推理无法可靠执行 CRC-16 校验，仅 FCS 失配的样本会被漏检",
        ]

        if not stream:
            return Analysis(
                verdict="clean",
                family=CLEAN,
                confidence=0.2,
                explanation="空字节流，无可分析内容。",
                checks="；".join(checks),
                model=self.model,
                simulated=True,
            )

        flag_positions = [index for index, value in enumerate(stream) if value == FLAG]
        leading = flag_positions[0] if flag_positions else len(stream)
        if leading:
            evidence.append(
                {
                    "offset": 0,
                    "bytes": " ".join(f"{b:02X}" for b in stream[:leading][:6]),
                    "why": "定界符之前出现无法归属的字节",
                }
            )

        segments: list[tuple[int, bytes]] = []
        for index in range(len(flag_positions) - 1):
            start = flag_positions[index] + 1
            end = flag_positions[index + 1]
            if end > start:
                segments.append((start, stream[start:end]))

        trailing_start = flag_positions[-1] + 1 if flag_positions else len(stream)
        trailing = stream[trailing_start:]
        if trailing:
            evidence.append(
                {
                    "offset": trailing_start,
                    "bytes": " ".join(f"{b:02X}" for b in trailing[:6]),
                    "why": "最后一个定界符之后仍有字节，帧没有闭合",
                }
            )

        invalid_escape = False
        short_segments = 0
        bad_headers = 0
        bad_controls = 0
        unknown_protocol = False
        logical_segments: list[tuple[int, bytes]] = []
        for start, segment in segments:
            logical, issues = unstuff(segment)
            for issue in issues:
                invalid_escape = True
                evidence.append(
                    {
                        "offset": start + issue.offset,
                        "bytes": f"7D {segment[issue.offset + 1]:02X}"
                        if issue.offset + 1 < len(segment)
                        else "7D",
                        "why": issue.message,
                    }
                )
            logical_segments.append((start, logical))
            if len(logical) < 6:
                short_segments += 1
            else:
                if logical[0] != 0xFF:
                    bad_headers += 1
                if logical[1] != 0x03:
                    bad_controls += 1
                if int.from_bytes(logical[2:4], "big") not in KNOWN_PROTOCOLS:
                    unknown_protocol = True

        multi_valid = (
            len(logical_segments) > 1
            and all(len(logical) >= 2 and logical[:2] == b"\xFF\x03"
                    for _, logical in logical_segments)
        )

        family = CLEAN
        verdict = "clean"
        confidence = 0.45
        explanation = "帧段结构正常；未验证 FCS，纯字节推理可能漏检 FCS 失配。"

        if invalid_escape:
            family, verdict, confidence = ESCAPE, "anomaly", 0.85
            explanation = "检测到非法或残缺转义，接收端无法正确还原原始字节。"
        elif leading:
            family, verdict, confidence = DELIMITER, "anomaly", 0.8
            explanation = "定界符之前存在杂散字节，帧边界发生错位。"
        elif trailing:
            family, verdict, confidence = TRUNCATION, "anomaly", 0.8
            explanation = "帧在最后一个定界符之后仍未闭合，属于截断。"
        elif len(segments) > 1 and not multi_valid:
            family, verdict, confidence = DELIMITER, "anomaly", 0.8
            explanation = "字节流被拆成多个结构不完整的帧段，疑似定界符错位。"
        elif short_segments == 1 and len(segments) == 1:
            family, verdict, confidence = TRUNCATION, "anomaly", 0.7
            explanation = "唯一帧段长度不足 6 字节，残帧被截断。"
        elif bad_headers or bad_controls or unknown_protocol:
            family, verdict, confidence = FIELD, "anomaly", 0.8
            explanation = "帧头地址、控制字段或协议字段不符合 PPP 约定。"
        elif not stream.endswith(bytes((FLAG,))):
            family, verdict, confidence = TRUNCATION, "anomaly", 0.7
            explanation = "字节流未以定界符结束。"
        elif len(stream) > 0:
            checks.append("未发现结构性异常，但 FCS 未被验证，存在漏检可能。")

        if not evidence and family == DELIMITER:
            evidence.append(
                {"offset": None, "bytes": "", "why": "多个帧段无法拼接成合法帧"}
            )

        return Analysis(
            verdict=verdict,
            family=family,
            confidence=confidence,
            explanation=explanation,
            evidence=evidence[:6],
            checks="；".join(checks),
            model=self.model,
            simulated=True,
        )


class LLMRouter:
    """根据环境配置选择真实 LLM 或离线仿真分析器。"""

    def __init__(self, config: LLMConfig | None = None) -> None:
        self.config = config or LLMConfig.from_env()
        self.live = LiveAnalyzer(self.config) if self.config.live else None
        self.offline = OfflineSimulator()

    @property
    def status(self) -> dict:
        return {
            "configured": self.live is not None,
            "mode": "live" if self.live else "simulated",
            "provider": self.config.provider,
            "model": self.config.model,
            "base_url": self.config.base_url,
            "key_from_env": bool(self.config.api_key),
            "note": (
                ""
                if self.live
                else "未检测到 API Key：当前为离线字节模式仿真，"
                "结论仅用于演示流程，不代表真实 LLM 输出。"
            ),
        }

    def analyze(self, stream: bytes, use_cache: bool = True) -> Analysis:
        if self.live is not None:
            return self.live.analyze(stream, use_cache=use_cache)
        return self.offline.analyze(stream, use_cache=use_cache)


__all__ = [
    "Analysis",
    "LLMConfig",
    "LLMError",
    "LLMRouter",
    "LiveAnalyzer",
    "OfflineSimulator",
    "build_prompt",
    "hexdump",
]
