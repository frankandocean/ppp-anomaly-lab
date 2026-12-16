"""零依赖的本地 Web 演示服务。

页面与接口都只依赖标准库：
    python -m ppp.web --port 8000

接口一览（JSON，UTF-8）：
    GET  /                     单页应用
    GET  /static/<file>        app.js / style.css
    GET  /report               实验报告 Markdown
    GET  /api/overview         项目与评测摘要
    GET  /api/scenarios        全部 27 个场景（含字节流与注入位置）
    GET  /api/evaluation       最近一次批量评测
    GET  /api/llm/status       LLM 配置状态
    POST /api/detect           规则 + LLM 分析一段字节流
    POST /api/build            构造 PPP 帧，对比填充开/关
    POST /api/evaluate         重新运行批量评测
    POST /api/llm/check        验证 API Key 与模型是否可用
"""

from __future__ import annotations

import argparse
import json
import re
import threading
import traceback
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import __version__
from .anomalies import FAMILY_LABELS
from .dataset import SCENARIOS, family_counts
from .evaluate import evaluate, render_markdown
from .frame import FLAG, KNOWN_PROTOCOLS, PPPFrame, protocol_name
from .llm import LLMError, LLMRouter
from .rules import analyze

ROOT = Path(__file__).resolve().parent.parent
WEB_DIR = ROOT / "web"
ARTIFACT_DIR = ROOT / "artifacts"
REPORT_PATH = ARTIFACT_DIR / "实验报告.md"
EVALUATION_PATH = ARTIFACT_DIR / "evaluation.json"

MAX_STREAM_BYTES = 8192
MAX_INFO_BYTES = 1500
MAX_BODY_BYTES = 256 * 1024
FAMILY_ORDER = ("clean", "delimiter", "escape", "fcs", "truncation", "field", "unknown")

STATIC_FILES = {
    "app.js": "application/javascript",
    "style.css": "text/css",
}

_HEX_NOISE = re.compile(r"[\s,;:_-]+")
_HEX_ONLY = re.compile(r"[0-9a-fA-F]+")


class ApiError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def parse_hex(text: Any, field: str = "字节流", allow_empty: bool = False) -> bytes:
    if text is None:
        text = ""
    if not isinstance(text, str):
        raise ApiError(400, f"{field}必须是字符串")
    cleaned = text.strip().replace("0x", "").replace("0X", "")
    cleaned = _HEX_NOISE.sub("", cleaned)
    if not cleaned:
        if allow_empty:
            return b""
        raise ApiError(400, f"{field}不能为空")
    if len(cleaned) % 2:
        raise ApiError(400, f"{field}的十六进制位数必须为偶数")
    if not _HEX_ONLY.fullmatch(cleaned):
        raise ApiError(400, f"{field}包含非十六进制字符")
    return bytes.fromhex(cleaned)


def parse_int_field(value: Any, field: str, maximum: int) -> int:
    if isinstance(value, bool):
        raise ApiError(400, f"{field}必须是数字")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise ApiError(400, f"{field}不能为空")
        try:
            number = int(text, 16)
        except ValueError as exc:
            raise ApiError(400, f"{field}必须是十六进制数") from exc
    else:
        raise ApiError(400, f"{field}必须是数字")
    if not 0 <= number <= maximum:
        raise ApiError(400, f"{field}超出范围 0x00 - 0x{maximum:02X}")
    return number


def parse_bool(value: Any, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str) and value.lower() in ("true", "1", "yes", "on"):
        return True
    if isinstance(value, str) and value.lower() in ("false", "0", "no", "off"):
        return False
    raise ApiError(400, "布尔参数取值不合法")


def _family_payload() -> list[dict]:
    counts = family_counts()
    return [
        {"key": key, "label": FAMILY_LABELS.get(key, key), "count": counts.get(key, 0)}
        for key in FAMILY_ORDER
        if counts.get(key, 0)
    ]


def _scenario_payload() -> list[dict]:
    items = []
    for scenario in SCENARIOS:
        item = scenario.to_api()
        item["family_label"] = FAMILY_LABELS.get(scenario.family, scenario.family)
        items.append(item)
    return items


def _load_evaluation() -> dict | None:
    try:
        return json.loads(EVALUATION_PATH.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, json.JSONDecodeError) as exc:
        raise ApiError(500, f"评测结果读取失败：{exc}") from exc


def _evaluation_summary(result: dict | None) -> dict | None:
    if not result:
        return None
    metrics = result.get("metrics") or {}
    rules = metrics.get("rules") or {}
    llm = metrics.get("llm") or {}
    return {
        "generated_at": result.get("generated_at"),
        "rules_family_accuracy": (rules.get("family") or {}).get("family_accuracy"),
        "rules_binary_accuracy": (rules.get("binary") or {}).get("accuracy"),
        "rules_mean_ms": (rules.get("latency") or {}).get("mean_ms"),
        "llm_family_accuracy": (llm.get("family") or {}).get("family_accuracy"),
        "llm_binary_accuracy": (llm.get("binary") or {}).get("accuracy"),
        "llm_mean_ms": (llm.get("latency") or {}).get("mean_ms"),
        "llm_simulated": bool(llm.get("simulated")),
    }


def _stream_parse_payload(stream: bytes) -> dict:
    detection = analyze(stream)
    report = detection.report
    return {
        "length": len(stream),
        "hex": stream.hex().upper(),
        "flag_count": stream.count(FLAG),
        "verdict": detection.verdict,
        "family": detection.family,
        "family_label": FAMILY_LABELS.get(detection.family, detection.family),
        "codes": detection.codes,
        "error_count": detection.error_count,
        "frames": [
            {
                "index": frame.index,
                "valid": frame.valid,
                "protocol": f"0x{frame.protocol:04X}" if frame.protocol is not None else None,
                "info_len": len(frame.info),
                "fcs_ok": frame.fcs_ok,
            }
            for frame in detection.frames
        ],
        "stray_count": len(report.stray) if report else 0,
    }


def build_frame(payload: dict) -> dict:
    protocol = parse_int_field(payload.get("protocol", "0021"), "协议字段", 0xFFFF)
    address = parse_int_field(payload.get("address", "FF"), "地址字段", 0xFF)
    control = parse_int_field(payload.get("control", "03"), "控制字段", 0xFF)
    info_format = payload.get("info_format", "text")
    if info_format not in ("text", "hex"):
        raise ApiError(400, "info_format 只能是 text 或 hex")

    raw_info = payload.get("info", "")
    if not isinstance(raw_info, str):
        raise ApiError(400, "信息字段必须是字符串")
    if info_format == "hex":
        info = parse_hex(raw_info, "信息字段", allow_empty=True)
    else:
        info = raw_info.encode("utf-8")
    if len(info) > MAX_INFO_BYTES:
        raise ApiError(400, f"信息字段不能超过 {MAX_INFO_BYTES} 字节")

    frame = PPPFrame(protocol=protocol, info=info, address=address, control=control)
    stuffed = frame.encode(stuffing=True)
    plain = frame.encode(stuffing=False)

    notes: list[str] = []
    if any(byte < 0x20 or byte in (FLAG, 0x7D) for byte in info):
        notes.append("信息字段含有标志 0x7E、转义符 0x7D 或小于 0x20 的字节，线缆上必须做字节填充。")
    elif stuffed != plain:
        notes.append("信息字段本身不需要转义；填充字节来自控制字段、协议字段等帧头中的小值字节（如 0x03）。")
    else:
        notes.append("本帧所有字节都可直接出现在线缆上，填充版与未填充版完全相同。")
    if plain.count(FLAG) > 2:
        notes.append(
            f"关闭填充后帧内出现 {plain.count(FLAG) - 2} 个裸 0x7E，接收端会把它们当成帧边界，帧被切碎。"
        )
    if protocol not in KNOWN_PROTOCOLS:
        notes.append("协议字段不在本项目登记表中，接收端可能报 unknown_protocol。")

    return {
        "frame": {
            "address": address,
            "control": control,
            "protocol": f"0x{protocol:04X}",
            "protocol_name": protocol_name(protocol),
            "info_len": len(info),
            "info_format": info_format,
            "fcs": f"{frame.fcs:04X}",
            "stuffed_hex": stuffed.hex().upper(),
            "plain_hex": plain.hex().upper(),
        },
        "stuffed": _stream_parse_payload(stuffed),
        "plain": _stream_parse_payload(plain),
        "notes": notes,
    }


def run_llm_check(router: LLMRouter) -> dict:
    status = router.status
    if not router.config.api_key:
        return {
            "ok": False,
            "status": status,
            "error": "未配置 API Key（PPP_LLM_API_KEY 或 LONGCAT_API_KEY），当前只能使用离线仿真。",
        }
    url = router.config.base_url.rstrip("/") + "/models"
    request = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {router.config.api_key}",
            "Accept": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            body = response.read(MAX_BODY_BYTES)
    except urllib.error.HTTPError as exc:
        detail = exc.read(600).decode("utf-8", "replace")
        return {
            "ok": False,
            "status": status,
            "http_status": exc.code,
            "error": f"HTTP {exc.code}：{detail}",
        }
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {"ok": False, "status": status, "error": f"网络请求失败：{exc}"}

    try:
        data = json.loads(body)
    except json.JSONDecodeError as exc:
        return {"ok": False, "status": status, "error": f"响应不是 JSON：{exc}"}

    models = [
        str(item.get("id"))
        for item in (data.get("data") or [])
        if isinstance(item, dict) and item.get("id")
    ]
    model_present = any(router.config.model in name for name in models)
    return {
        "ok": True,
        "status": status,
        "http_status": 200,
        "model_present": model_present,
        "models": models[:30],
        "note": (
            ""
            if model_present
            else "API Key 有效，但模型列表中没有当前模型名，调用 chat/completions 可能失败。"
        ),
    }


class LabServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: tuple[str, int], router: LLMRouter | None = None):
        super().__init__(address, LabHandler)
        self.router = router or LLMRouter()
        self.eval_lock = threading.Lock()
        self.started_at = datetime.now().astimezone().isoformat(timespec="seconds")


class LabHandler(BaseHTTPRequestHandler):
    server: LabServer
    protocol_version = "HTTP/1.1"

    # ---------- 基础设施 ----------

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        print(f"[web] {self.address_string()} {format % args}")

    def _send(
        self,
        status: int,
        body: bytes,
        content_type: str,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

    def _error(self, status: int, message: str, detail: str = "") -> None:
        payload: dict[str, Any] = {"error": message}
        if detail:
            payload["detail"] = detail
        self._json(status, payload)

    def _read_json(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise ApiError(400, "Content-Length 不合法")
        if length <= 0:
            return {}
        if length > MAX_BODY_BYTES:
            raise ApiError(413, "请求体过大")
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ApiError(400, f"请求体不是合法 JSON：{exc}")
        if not isinstance(data, dict):
            raise ApiError(400, "请求体必须是 JSON 对象")
        return data

    def _serve_file(self, path: Path, content_type: str, filename: str | None = None) -> None:
        try:
            body = path.read_bytes()
        except FileNotFoundError:
            self._error(404, f"文件不存在：{path.name}")
            return
        headers = None
        if filename:
            quoted = urllib.parse.quote(filename)
            headers = {"Content-Disposition": f"inline; filename*=UTF-8''{quoted}"}
        self._send(200, body, content_type, headers)

    # ---------- 路由 ----------

    def do_GET(self) -> None:  # noqa: N802
        try:
            path = self.path.split("?", 1)[0].split("#", 1)[0]
            if path in ("/", "/index.html"):
                self._serve_file(WEB_DIR / "index.html", "text/html; charset=utf-8")
            elif path.startswith("/static/"):
                name = path[len("/static/") :]
                if name not in STATIC_FILES:
                    self._error(404, f"静态资源不存在：{name}")
                    return
                self._serve_file(WEB_DIR / name, f"{STATIC_FILES[name]}; charset=utf-8")
            elif path == "/report":
                if not REPORT_PATH.exists():
                    self._error(404, "实验报告尚未生成，请先运行 python run.py report")
                    return
                self._serve_file(REPORT_PATH, "text/markdown; charset=utf-8", "实验报告.md")
            elif path == "/api/overview":
                self._json(200, self._overview())
            elif path == "/api/scenarios":
                self._json(
                    200,
                    {
                        "families": _family_payload(),
                        "scenarios": _scenario_payload(),
                        "llm": self.server.router.status,
                    },
                )
            elif path == "/api/evaluation":
                result = _load_evaluation()
                if result is None:
                    self._error(404, "尚未生成批量评测结果，请先运行 python run.py eval")
                    return
                self._json(200, {"evaluation": result})
            elif path == "/api/llm/status":
                self._json(200, {"status": self.server.router.status})
            elif path == "/api/health":
                self._json(
                    200,
                    {
                        "ok": True,
                        "version": __version__,
                        "started_at": self.server.started_at,
                        "llm": self.server.router.status,
                    },
                )
            else:
                self._error(404, f"未知路径：{path}")
        except ApiError as exc:
            self._error(exc.status, exc.message)
        except Exception:  # noqa: BLE001 - 顶层兜底，记录堆栈但不泄露给客户端
            traceback.print_exc()
            self._error(500, "服务器内部错误")

    def do_POST(self) -> None:  # noqa: N802
        try:
            path = self.path.split("?", 1)[0]
            payload = self._read_json()
            if path == "/api/detect":
                self._json(200, self._detect(payload))
            elif path == "/api/build":
                self._json(200, build_frame(payload))
            elif path == "/api/evaluate":
                self._json(200, self._evaluate(payload))
            elif path == "/api/llm/check":
                self._json(200, run_llm_check(self.server.router))
            else:
                self._error(404, f"未知接口：{path}")
        except ApiError as exc:
            self._error(exc.status, exc.message)
        except Exception:  # noqa: BLE001
            traceback.print_exc()
            self._error(500, "服务器内部错误")

    # ---------- 业务 ----------

    def _detect(self, payload: dict) -> dict:
        stream = parse_hex(payload.get("hex"), "字节流")
        if len(stream) > MAX_STREAM_BYTES:
            raise ApiError(400, f"字节流不能超过 {MAX_STREAM_BYTES} 字节")
        detection = analyze(stream)
        run_llm = parse_bool(payload.get("run_llm"), True)
        use_cache = parse_bool(payload.get("use_cache"), True)
        analysis = None
        llm_error = ""
        if run_llm:
            try:
                analysis = self.server.router.analyze(stream, use_cache=use_cache).to_dict()
            except LLMError as exc:
                llm_error = str(exc)
        return {
            "stream": {"hex": stream.hex().upper(), "length": len(stream)},
            "rules": detection.to_dict(),
            "llm": analysis,
            "llm_error": llm_error,
            "llm_status": self.server.router.status,
        }

    def _evaluate(self, payload: dict) -> dict:
        use_cache = parse_bool(payload.get("use_cache"), True)
        if not self.server.eval_lock.acquire(timeout=5):
            raise ApiError(409, "已有评测任务在运行，请稍后再试")
        try:
            result = evaluate(router=self.server.router, use_cache=use_cache)
            ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
            EVALUATION_PATH.write_text(
                json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            (ARTIFACT_DIR / "evaluation.md").write_text(
                render_markdown(result), encoding="utf-8"
            )
        finally:
            self.server.eval_lock.release()
        return {"evaluation": result}

    def _overview(self) -> dict:
        result = _load_evaluation()
        return {
            "name": "PPP Frame Lab",
            "version": __version__,
            "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "started_at": self.server.started_at,
            "dataset": {
                "total": len(SCENARIOS),
                "family_counts": family_counts(),
                "families": _family_payload(),
                "tricky": [scenario.sid for scenario in SCENARIOS if scenario.tricky],
            },
            "llm": self.server.router.status,
            "evaluation": _evaluation_summary(result),
            "protocols": [
                {"value": f"{value:04X}", "label": name}
                for value, name in KNOWN_PROTOCOLS.items()
            ],
            "limits": {
                "stream_bytes": MAX_STREAM_BYTES,
                "info_bytes": MAX_INFO_BYTES,
            },
            "fcs_good_residue": "0xF0B8",
        }


def serve(
    host: str = "127.0.0.1",
    port: int = 8000,
    router: LLMRouter | None = None,
    open_browser: bool = False,
) -> LabServer:
    if not (WEB_DIR / "index.html").exists():
        raise FileNotFoundError(f"找不到页面文件：{WEB_DIR / 'index.html'}")
    server = LabServer((host, port), router=router)
    host, port = server.server_address[:2]
    print(f"PPP Frame Lab 已启动：http://{host}:{port}/")
    print(f"LLM 模式：{server.router.status['mode']}（{server.router.status['model']}）")
    print("按 Ctrl+C 停止。")
    if open_browser:
        import webbrowser

        webbrowser.open(f"http://{host}:{port}/")
    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PPP Frame Lab Web 服务")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args(argv)
    server = serve(host=args.host, port=args.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止。")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
