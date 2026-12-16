"""规则方法 vs LLM 方法的批量对比评测。

运行方式：
    python -m ppp.evaluate          # 使用环境变量配置的 LLM
    python -m ppp.evaluate --no-cache --quiet

结果同时写入 ``artifacts/evaluation.json`` 与 ``artifacts/evaluation.md``。
"""

from __future__ import annotations

import argparse
import json
import statistics
from datetime import datetime
from pathlib import Path

from .dataset import SCENARIOS, family_counts
from .llm import LLMError, LLMRouter
from .rules import analyze

ARTIFACT_DIR = Path(__file__).resolve().parent.parent / "artifacts"
FAMILIES = ("clean", "delimiter", "escape", "fcs", "truncation", "field", "unknown")


def _percent(value: float) -> str:
    return f"{value * 100:.1f}%"


def _binary_stats(rows: list[dict], key: str) -> dict:
    tp = fp = tn = fn = 0
    for row in rows:
        expected_anomaly = row["family"] != "clean"
        prediction = row.get(key) or {}
        predicted_anomaly = prediction.get("verdict") in ("anomaly", "suspicious")
        if expected_anomaly and predicted_anomaly:
            tp += 1
        elif expected_anomaly and not predicted_anomaly:
            fn += 1
        elif not expected_anomaly and predicted_anomaly:
            fp += 1
        else:
            tn += 1
    total = tp + fp + tn + fn
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "accuracy": (tp + tn) / total if total else 0.0,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
    }


def _family_stats(rows: list[dict], key: str) -> dict:
    correct = sum(1 for row in rows if row.get(key) and row[key]["family"] == row["family"])
    total = sum(1 for row in rows if row.get(key))
    confusion: dict[str, dict[str, int]] = {
        expected: {predicted: 0 for predicted in FAMILIES} for expected in FAMILIES
    }
    per_family: dict[str, dict] = {}
    for label in FAMILIES:
        expected_rows = [row for row in rows if row["family"] == label and row.get(key)]
        hits = sum(1 for row in expected_rows if row[key]["family"] == label)
        per_family[label] = {
            "support": len(expected_rows),
            "recall": hits / len(expected_rows) if expected_rows else None,
        }
    for row in rows:
        if not row.get(key):
            continue
        expected = row["family"]
        predicted = row[key]["family"]
        confusion.setdefault(expected, {}).setdefault(predicted, 0)
        confusion[expected][predicted] += 1

    non_tricky = [row for row in rows if not row["tricky"] and row.get(key)]
    non_tricky_correct = sum(
        1 for row in non_tricky if row[key]["family"] == row["family"]
    )
    return {
        "family_accuracy": correct / total if total else 0.0,
        "family_accuracy_non_tricky": (
            non_tricky_correct / len(non_tricky) if non_tricky else 0.0
        ),
        "family_correct": correct,
        "family_total": total,
        "per_family": per_family,
        "confusion": confusion,
    }


def _latency_stats(values: list[float]) -> dict:
    if not values:
        return {"count": 0, "mean_ms": None, "median_ms": None, "p95_ms": None}
    ordered = sorted(values)
    p95 = ordered[min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1))))]
    return {
        "count": len(values),
        "mean_ms": round(statistics.fmean(values), 2),
        "median_ms": round(statistics.median(values), 2),
        "p95_ms": round(p95, 2),
    }


def _token_stats(rows: list[dict]) -> dict:
    prompt = completion = calls = 0
    for row in rows:
        usage = (row.get("llm") or {}).get("usage") or {}
        if not usage:
            continue
        calls += 1
        prompt += int(usage.get("prompt_tokens") or 0)
        completion += int(usage.get("completion_tokens") or 0)
    return {
        "calls_with_usage": calls,
        "prompt_tokens": prompt,
        "completion_tokens": completion,
        "total_tokens": prompt + completion,
    }


def _metrics_for(rows: list[dict], key: str) -> dict:
    available = [row for row in rows if row.get(key)]
    family = _family_stats(available, key)
    binary = _binary_stats(available, key)
    latency = _latency_stats(
        [row[key].get("elapsed_ms", row[key].get("latency_ms", 0.0)) for row in available]
    )
    return {
        "evaluated": len(available),
        "errors": len(rows) - len(available),
        "family": family,
        "binary": binary,
        "latency": latency,
    }


def evaluate(
    router: LLMRouter | None = None,
    use_cache: bool = True,
    progress=None,
) -> dict:
    """跑完整数据集，返回可直接 JSON 序列化的评测结果。"""
    router = router or LLMRouter()
    rows: list[dict] = []
    for index, scenario in enumerate(SCENARIOS, start=1):
        if progress:
            progress(index, len(SCENARIOS), scenario)
        detection = analyze(scenario.stream)
        row = {
            "sid": scenario.sid,
            "title": scenario.title,
            "family": scenario.family,
            "tricky": scenario.tricky,
            "description": scenario.description,
            "expected_codes": scenario.expected_codes,
            "rules": {
                "verdict": detection.verdict,
                "family": detection.family,
                "codes": detection.codes,
                "error_count": detection.error_count,
                "elapsed_ms": round(detection.elapsed_ms, 3),
                "findings": [
                    {
                        "code": finding.code,
                        "severity": finding.severity,
                        "offset": finding.offset,
                        "length": finding.length,
                        "message": finding.message,
                    }
                    for finding in detection.findings
                ],
            },
        }
        try:
            analysis = router.analyze(scenario.stream, use_cache=use_cache)
            row["llm"] = analysis.to_dict()
        except LLMError as exc:
            row["llm"] = None
            row["llm_error"] = str(exc)
        rows.append(row)

    rules = _metrics_for(rows, "rules")
    llm = _metrics_for(rows, "llm")
    llm.update(_token_stats(rows))
    llm["simulated"] = (rows[0].get("llm") or {}).get("simulated", True) if rows else True

    agreement = 0
    compared = 0
    for row in rows:
        if not row.get("llm"):
            continue
        compared += 1
        rules_anomaly = row["rules"]["verdict"] != "clean"
        llm_anomaly = row["llm"]["verdict"] in ("anomaly", "suspicious")
        agreement += 1 if rules_anomaly == llm_anomaly else 0

    result = {
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "dataset": {
            "total": len(SCENARIOS),
            "family_counts": family_counts(),
            "tricky": [scenario.sid for scenario in SCENARIOS if scenario.tricky],
        },
        "llm_config": router.status,
        "metrics": {
            "rules": rules,
            "llm": llm,
            "comparison": {
                "anomaly_agreement": agreement / compared if compared else 0.0,
                "compared": compared,
            },
        },
        "scenarios": rows,
    }
    return result


def render_markdown(result: dict) -> str:
    rules = result["metrics"]["rules"]
    llm = result["metrics"]["llm"]
    lines = [
        "# 规则方法 vs LLM 方法：批量评测",
        "",
        f"- 生成时间：{result['generated_at']}",
        f"- 数据集：{result['dataset']['total']} 个场景，族分布 {result['dataset']['family_counts']}",
        f"- LLM：{result['llm_config']['provider']} / {result['llm_config']['model']} "
        f"（{result['llm_config']['mode']}）",
        "",
        "| 指标 | 规则方法 | LLM 方法 |",
        "| --- | --- | --- |",
        f"| 族级准确率（全部） | {_percent(rules['family']['family_accuracy'])} | {_percent(llm['family']['family_accuracy'])} |",
        f"| 族级准确率（非 tricky） | {_percent(rules['family']['family_accuracy_non_tricky'])} | {_percent(llm['family']['family_accuracy_non_tricky'])} |",
        f"| 异常二分类准确率 | {_percent(rules['binary']['accuracy'])} | {_percent(llm['binary']['accuracy'])} |",
        f"| 异常检出率（Recall） | {_percent(rules['binary']['recall'])} | {_percent(llm['binary']['recall'])} |",
        f"| 误报率（FP 数） | {rules['binary']['fp']} | {llm['binary']['fp']} |",
        f"| 平均处理时延 | {rules['latency']['mean_ms']} ms | {llm['latency']['mean_ms']} ms |",
        f"| 模拟结果 | 否 | {'是（无 API Key，离线仿真）' if llm.get('simulated') else '否'} |",
        "",
        "## 混淆矩阵（规则方法）",
        "",
        "| 期望 \\ 预测 | " + " | ".join(FAMILIES) + " |",
        "| --- | " + " | ".join("---" for _ in FAMILIES) + " |",
    ]
    for expected in FAMILIES:
        row = rules["family"]["confusion"].get(expected, {})
        cells = " | ".join(str(row.get(predicted, 0)) for predicted in FAMILIES)
        lines.append(f"| {expected} | {cells} |")

    lines += [
        "",
        "## 逐场景结果",
        "",
        "| 场景 | 期望 | 规则判定 | LLM 判定 | LLM 置信度 |",
        "| --- | --- | --- | --- | --- |",
    ]
    for row in result["scenarios"]:
        llm_part = row.get("llm") or {}
        lines.append(
            "| {sid} {title} | {family} | {rules} | {llm} | {conf} |".format(
                sid=row["sid"],
                title=row["title"],
                family=row["family"],
                rules=row["rules"]["family"],
                llm=llm_part.get("family", "调用失败"),
                conf=llm_part.get("confidence", "-"),
            )
        )
    lines += [
        "",
        "> 说明：离线仿真器不做 FCS 校验，因此仅 FCS 失配的场景会被漏检；",
        "> 配置 API Key 后重跑即可得到真实 LongCat 模型结果。",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PPP 异常检测规则 vs LLM 批量评测")
    parser.add_argument("--no-cache", action="store_true", help="忽略 LLM 响应缓存")
    parser.add_argument("--quiet", action="store_true", help="不打印逐场景进度")
    args = parser.parse_args(argv)

    def progress(index: int, total: int, scenario) -> None:
        print(f"[{index:02d}/{total}] {scenario.sid} {scenario.title}")

    result = evaluate(
        use_cache=not args.no_cache,
        progress=None if args.quiet else progress,
    )
    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    json_path = ARTIFACT_DIR / "evaluation.json"
    md_path = ARTIFACT_DIR / "evaluation.md"
    json_path.write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    md_path.write_text(render_markdown(result), encoding="utf-8")

    rules = result["metrics"]["rules"]
    llm = result["metrics"]["llm"]
    print()
    print(f"规则：族级准确率 {_percent(rules['family']['family_accuracy'])}，"
          f"二分类准确率 {_percent(rules['binary']['accuracy'])}，"
          f"平均 {rules['latency']['mean_ms']} ms")
    print(f"LLM ：族级准确率 {_percent(llm['family']['family_accuracy'])}，"
          f"二分类准确率 {_percent(llm['binary']['accuracy'])}，"
          f"模式 {result['llm_config']['mode']}")
    print(f"结果已写入 {json_path} 和 {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
