#!/usr/bin/env python3
"""PPP Frame Lab 统一入口。

用法：
    python run.py                 启动 Web 演示（默认 127.0.0.1:8000）
    python run.py serve --port 8080
    python run.py eval            运行规则 vs LLM 批量评测
    python run.py report          生成实验报告 Markdown
    python run.py demo [--sid d01] 在终端演示场景检测
    python run.py check           检查 LLM 配置与网络
    python run.py test            运行单元测试
"""

from __future__ import annotations

import argparse
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ppp import __version__  # noqa: E402
from ppp.anomalies import FAMILY_LABELS  # noqa: E402
from ppp.dataset import SCENARIOS, family_counts, get  # noqa: E402
from ppp.evaluate import evaluate, render_markdown  # noqa: E402
from ppp.llm import LLMError, LLMRouter, hexdump  # noqa: E402
from ppp.rules import analyze  # noqa: E402

ARTIFACT_DIR = ROOT / "artifacts"


def configure_stdio() -> None:
    """在管道/重定向场景下统一输出 UTF-8，避免 GBK 乱码。"""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure:
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass


def cmd_serve(args: argparse.Namespace) -> int:
    from ppp.web import serve

    try:
        server = serve(host=args.host, port=args.port, open_browser=args.open)
    except OSError as exc:
        print(f"启动失败：{exc}", file=sys.stderr)
        print("端口可能被占用，试试 python run.py serve --port 8080", file=sys.stderr)
        return 1
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n已停止。")
    finally:
        server.server_close()
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    def progress(index: int, total: int, scenario) -> None:
        print(f"[{index:02d}/{total}] {scenario.sid} {scenario.title}")

    result = evaluate(use_cache=not args.no_cache, progress=None if args.quiet else progress)
    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    json_path = ARTIFACT_DIR / "evaluation.json"
    md_path = ARTIFACT_DIR / "evaluation.md"
    json_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown(result), encoding="utf-8")

    rules = result["metrics"]["rules"]
    llm = result["metrics"]["llm"]
    print()
    print(
        f"规则：族级 {rules['family']['family_accuracy'] * 100:.1f}%，"
        f"二分类 {rules['binary']['accuracy'] * 100:.1f}%，"
        f"平均 {rules['latency']['mean_ms']} ms"
    )
    print(
        f"LLM ：族级 {llm['family']['family_accuracy'] * 100:.1f}%，"
        f"二分类 {llm['binary']['accuracy'] * 100:.1f}%，"
        f"模式 {result['llm_config']['mode']}"
    )
    print(f"结果已写入 {json_path}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    from ppp.report import main as report_main

    return report_main([])


def cmd_demo(args: argparse.Namespace) -> int:
    router = LLMRouter()
    if args.sid:
        try:
            scenarios = [get(args.sid)]
        except KeyError:
            print(f"未知场景 {args.sid!r}；可用场景：{', '.join(s.sid for s in SCENARIOS)}", file=sys.stderr)
            return 2
    else:
        scenarios = list(SCENARIOS)

    print(f"PPP Frame Lab {__version__} · 终端演示")
    print(f"LLM：{router.status['provider']} / {router.status['model']}（{router.status['mode']}）")
    if not router.status["configured"]:
        print("提示：未配置 API Key，LLM 栏为离线字节仿真。")
    print(f"数据集：{len(SCENARIOS)} 个场景 {family_counts()}")
    print("=" * 72)

    failures = 0
    for scenario in scenarios:
        detection = analyze(scenario.stream)
        try:
            analysis = router.analyze(scenario.stream)
            llm_text = (
                f"{analysis.verdict} / {FAMILY_LABELS.get(analysis.family, analysis.family)} "
                f"({analysis.confidence:.0%}{'，仿真' if analysis.simulated else ''})"
            )
        except LLMError as exc:
            llm_text = f"调用失败：{exc}"
            failures += 1

        hit = "命中" if detection.family == scenario.family else "偏差"
        print()
        print(f"[{scenario.sid}] {scenario.title}")
        print(f"  期望类别 : {FAMILY_LABELS.get(scenario.family, scenario.family)}"
              f"{'（tricky）' if scenario.tricky else ''}")
        print(f"  字节流   : {scenario.stream.hex(' ').upper()}")
        print(f"  规则     : {detection.verdict} / "
              f"{FAMILY_LABELS.get(detection.family, detection.family)} "
              f"[{hit}] {detection.elapsed_ms:.2f} ms")
        for finding in detection.findings[:3]:
            print(f"             - {finding.code} @0x{finding.offset:04X}: {finding.message}")
        print(f"  LLM      : {llm_text}")
        if args.hex and scenario.sid.startswith(("e", "d")):
            print("  十六进制 :")
            for line in hexdump(scenario.stream).splitlines():
                print(f"             {line}")

    print()
    print(f"完成：{len(scenarios)} 个场景" + (f"，LLM 失败 {failures} 次" if failures else ""))
    return 0 if failures == 0 else 1


def cmd_check(args: argparse.Namespace) -> int:
    from ppp.web import run_llm_check

    router = LLMRouter()
    result = run_llm_check(router)
    status = result.get("status") or router.status
    print(f"LLM 模式 : {status['mode']}")
    print(f"提供方   : {status['provider']}")
    print(f"模型     : {status['model']}")
    print(f"Base URL : {status['base_url']}")
    print(f"API Key  : {'已配置' if status['key_from_env'] else '未配置'}")
    if result.get("ok"):
        print(f"连通性   : OK（HTTP {result.get('http_status')}）")
        print(f"模型在列 : {'是' if result.get('model_present') else '否'}")
        if result.get("note"):
            print(f"提示     : {result['note']}")
        return 0
    print(f"检查结果 : 失败 - {result.get('error')}")
    if not status["key_from_env"]:
        print()
        print("配置方式（PowerShell）：")
        print('  $env:PPP_LLM_API_KEY = "<your-key>"')
        print('  $env:PPP_LLM_MODEL = "LongCat-Flash-Lite"')
        print("  python run.py check")
        print("LongCat-Flash-Lite 已于 2026-05-29 从 LongCat API 平台退役，")
        print("如不可用请通过 PPP_LLM_MODEL 换成当前可用模型。")
    return 1


def cmd_test(args: argparse.Namespace) -> int:
    suite = unittest.TestLoader().discover(str(ROOT / "tests"), pattern="test_*.py")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="run.py",
        description="PPP 帧同步的规则检测与 AI 异常分析实验",
    )
    parser.add_argument("--version", action="version", version=f"PPP Frame Lab {__version__}")
    subparsers = parser.add_subparsers(dest="command")

    serve = subparsers.add_parser("serve", help="启动 Web 演示")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument("--open", action="store_true", help="启动后自动打开浏览器")
    serve.set_defaults(func=cmd_serve)

    evaluate_parser = subparsers.add_parser("eval", help="运行批量评测")
    evaluate_parser.add_argument("--no-cache", action="store_true")
    evaluate_parser.add_argument("--quiet", action="store_true")
    evaluate_parser.set_defaults(func=cmd_eval)

    report = subparsers.add_parser("report", help="生成实验报告")
    report.set_defaults(func=cmd_report)

    demo = subparsers.add_parser("demo", help="终端演示场景检测")
    demo.add_argument("--sid", help="只演示一个场景，例如 d01")
    demo.add_argument("--hex", action="store_true", help="打印异常场景的十六进制")
    demo.set_defaults(func=cmd_demo)

    check = subparsers.add_parser("check", help="检查 LLM 配置")
    check.set_defaults(func=cmd_check)

    test = subparsers.add_parser("test", help="运行单元测试")
    test.set_defaults(func=cmd_test)
    return parser


def main(argv: list[str] | None = None) -> int:
    configure_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        args = parser.parse_args(["serve"])
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("\n已中断。")
        return 130
    except Exception as exc:  # noqa: BLE001 - CLI 顶层错误直接呈现
        print(f"错误：{exc}", file=sys.stderr)
        if args.command in ("demo", "check", "eval"):
            raise
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
