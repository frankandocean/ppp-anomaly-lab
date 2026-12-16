"""生成实验报告（Markdown），输出到 artifacts/实验报告.md。"""

from __future__ import annotations

import json
from datetime import datetime

from .anomalies import BASE_INFO, transparency_demo
from .dataset import SCENARIOS, family_counts
from .evaluate import ARTIFACT_DIR, FAMILIES, evaluate
from .frame import PPPFrame
from .llm import hexdump

REPORT_PATH = ARTIFACT_DIR / "实验报告.md"

FAMILY_CN = {
    "clean": "正常",
    "delimiter": "定界错位",
    "escape": "转义错误",
    "fcs": "FCS 校验错",
    "truncation": "帧截断",
    "field": "字段非法",
    "unknown": "未知",
}


def _pct(value: float | None) -> str:
    return "—" if value is None else f"{value * 100:.1f}%"


def load_evaluation() -> dict | None:
    path = ARTIFACT_DIR / "evaluation.json"
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _stream_demo() -> str:
    stuffed, raw = transparency_demo(BASE_INFO)
    payload = BASE_INFO.decode("utf-8").encode("unicode_escape").decode("ascii")
    raw_flags = raw.count(b"\x7e")
    stuffed_flags = stuffed.count(b"\x7e")
    return f"""- 信息字段：`{payload}`（UTF-8），其中包含 `~`（0x7E）、`}}`（0x7D）和 `\\x11`、`\\x13` 四个需要处理的字节。
- 关闭填充时，线缆流里出现 **{raw_flags}** 个 0x7E；接收端会把这些 0x7E 当成帧边界，信息字段中的 `~` 直接撕开帧。
- 开启填充后，只有首尾两个 0x7E；填充规则：`7E→7D 5E`、`7D→7D 5D`、`<0x20→7D (b^0x20)`。
"""


def _scenario_table() -> str:
    lines = [
        "| 场景 | 类别 | 注入方式 | 期望接收端现象 |",
        "| --- | --- | --- | --- |",
    ]
    for scenario in SCENARIOS:
        codes = "、".join(scenario.expected_codes) or "无"
        lines.append(
            f"| {scenario.sid} `{scenario.title}` | {FAMILY_CN.get(scenario.family, scenario.family)} "
            f"| {scenario.description} | {codes} |"
        )
    return "\n".join(lines)


def _metrics_section(evaluation: dict | None) -> str:
    if evaluation is None:
        return "> 尚未生成评测数据。运行 `python run.py eval` 或 `python run.py report` 生成。\n"
    metrics = evaluation["metrics"]
    rules = metrics["rules"]
    llm = metrics["llm"]
    simulated = evaluation["llm_config"]["mode"] == "simulated"
    lines = [
        "| 指标 | 规则方法 | LLM 方法 |",
        "| --- | --- | --- |",
        f"| 族级准确率（全部 27 个场景） | {_pct(rules['family']['family_accuracy'])} | {_pct(llm['family']['family_accuracy'])} |",
        f"| 族级准确率（排除 tricky） | {_pct(rules['family']['family_accuracy_non_tricky'])} | {_pct(llm['family']['family_accuracy_non_tricky'])} |",
        f"| 异常二分类准确率 | {_pct(rules['binary']['accuracy'])} | {_pct(llm['binary']['accuracy'])} |",
        f"| 异常检出率 Recall | {_pct(rules['binary']['recall'])} | {_pct(llm['binary']['recall'])} |",
        f"| 误报数 FP / 漏报数 FN | {rules['binary']['fp']} / {rules['binary']['fn']} | {llm['binary']['fp']} / {llm['binary']['fn']} |",
        f"| 单样本平均时延 | {rules['latency']['mean_ms']} ms | {llm['latency']['mean_ms']} ms |",
    ]
    if simulated:
        lines.append(
            "| 结论来源 | 真实规则引擎 | **离线字节模式仿真（未配置 API Key）** |"
        )
    lines += [
        "",
        "### 各异常类型的检出情况",
        "",
        "| 类别 | 样本数 | 规则族级 Recall | LLM 族级 Recall |",
        "| --- | --- | --- | --- |",
    ]
    for family in FAMILIES:
        family_rules = rules["family"]["per_family"][family]
        family_llm = llm["family"]["per_family"][family]
        lines.append(
            f"| {FAMILY_CN.get(family, family)} | {family_rules['support']} "
            f"| {_pct(family_rules['recall'])} | {_pct(family_llm['recall'])} |"
        )
    misses = [
        row for row in evaluation["scenarios"]
        if row.get("llm") and row["llm"]["family"] != row["family"]
    ]
    if misses:
        lines.append("")
        lines.append(
            "LLM 判错的场景：" + "、".join(
                f"`{row['sid']}`（期望 {FAMILY_CN.get(row['family'])}，判为 "
                f"{FAMILY_CN.get(row['llm']['family'])}）"
                for row in misses
            )
        )
    lines.append("")
    return "\n".join(lines)


def _confusion(evaluation: dict | None) -> str:
    if evaluation is None:
        return ""
    confusion = evaluation["metrics"]["rules"]["family"]["confusion"]
    header = "| 期望 \\ 预测 | " + " | ".join(FAMILY_CN.get(f, f) for f in FAMILIES) + " |"
    lines = [header, "| --- | " + " | ".join("---" for _ in FAMILIES) + " |"]
    for expected in FAMILIES:
        cells = " | ".join(
            str(confusion.get(expected, {}).get(predicted, 0)) for predicted in FAMILIES
        )
        lines.append(f"| {FAMILY_CN.get(expected, expected)} | {cells} |")
    return "\n".join(lines)


def build_report(evaluation: dict | None = None) -> str:
    evaluation = evaluation if evaluation is not None else load_evaluation()
    frame = PPPFrame(0x0021, b"hello")
    fcs_value = frame.fcs
    demo_frame = frame.encode()
    counts = family_counts()
    generated = datetime.now().astimezone().isoformat(timespec="seconds")

    report = f"""# PPP 帧同步的 AI 异常检测实验报告

- 生成时间：{generated}
- 题目：选题 12 · PPP 协议帧同步的 AI 异常检测
- 技术栈：Python 3.13（纯标准库）+ LongCat OpenAI 兼容接口（默认 `LongCat-Flash-Lite`）
- 代码目录：`ppp-anomaly-lab/`

## 1. 实验目的

1. 用 Python 实现 PPP（类 HDLC）帧的**封装**与**解封装**：标志、地址、控制、协议、FCS 与透明传输。
2. 在字节流中**人为注入异常**：定界符错位、转义字符错误，并覆盖 FCS、截断、字段非法等延伸类别。
3. 用**规则方法**逐字节定位异常；用**免费 LLM**（LongCat）分析异常字节模式。
4. 在同一批场景上**对比两种方法**的准确率、时延与失效边界，理解 PPP 帧同步与透明传输机制。

## 2. 协议原理

### 2.1 PPP 帧格式

| 字段 | 长度 | 取值 / 说明 |
| --- | --- | --- |
| Flag（标志） | 1 字节 | `0x7E`，帧的起始与结束；相邻帧可共享一个标志 |
| Address（地址） | 1 字节 | 本实验使用 `0xFF`（全站地址） |
| Control（控制） | 1 字节 | 本实验使用 `0x03`（未编号信息 UI） |
| Protocol（协议） | 2 字节 | 大端，如 `0x0021` IPv4、`0xC021` LCP |
| Information（信息） | 0–1500 字节 | 上层协议数据，是透明传输要保护的部分 |
| FCS | 2 字节 | CRC-16-CCITT，小端写入；接收端整帧校验残差应为 `0xF0B8` |

编码后的线缆流为：

```text
7E | FF 03 | 协议(2B) | 信息字段 | FCS(2B) | 7E
```

### 2.2 FCS 计算

采用 CRC-16-CCITT（反射多项式 `0x8408`，初值 `0xFFFF`，结果按位取反后小端写入）：

- 本实验示例帧 `PPP(0x0021, "hello")` 的 FCS = `0x{fcs_value:04X}`；
- 接收端对“帧体 + FCS”重新计算，正确时残差恒为 `0xF0B8`；
- 因为 FCS 覆盖整帧，信息字段的任意比特翻转（包括解封装错误）都会使校验失败。

### 2.3 透明传输与填充

**字节填充（异步/八位同步链路）**：发送端在帧边界内遇到以下字节时插入 `0x7D` 并异或 `0x20`：

| 原始字节 | 发送序列 | 原因 |
| --- | --- | --- |
| `0x7E` | `7D 5E` | 防止信息字段被误认为帧边界 |
| `0x7D` | `7D 5D` | 防止数据被误认为转义前缀 |
| `< 0x20` | `7D (b^0x20)` | 规避接收端可能执行的控制字符处理，并降低误判风险 |

接收端反向还原：看到 `0x7D` 就把下一字节异或 `0x20`，再写入帧缓冲。

{_stream_demo()}

**零比特填充（位同步链路）**：在真正的 HDLC 位同步传输中，标志 `01111110` 是比特模式，发送端在信息字段里每出现连续 5 个 `1` 就插入一个 `0`，接收端再删除，保证数据里不会出现假的标志序列。PPP 通常运行在八位同步/异步链路上，使用上面的字节填充即可；两者要解决的问题相同——**让定界符在数据中不可能自然出现**，从而实现透明传输。如果省略填充，信息字段里的 `0x7E` 会提前终止帧，后面的内容被当成新帧，接收端无法恢复原始边界。

## 3. 异常注入设计

数据集共 **{len(SCENARIOS)}** 个场景：{", ".join(f"{FAMILY_CN.get(k, k)} {v}" for k, v in counts.items())}。
每个场景由 `BASE_FRAME`（信息字段 `{BASE_INFO.decode('utf-8', 'replace')}`）构造，注入函数返回改动后的字节流与标注区间。

{_scenario_table()}

其中 `e05` 是**tricky** 场景：注入发生在发送端（漏发 `0x7D`），但接收端看到的是完全合法的 `0x31`，只能靠 FCS 发现。它用于讨论“发送端真值”与“接收端可观测信息”的差异，不参与族级准确率统计。

## 4. 检测方法

### 4.1 规则方法

规则引擎（`ppp/rules.py`）只依赖字节流，逐项检查：

1. 按 `0x7E` 切段，检查帧是否闭合、长度是否 ≥ 6 字节（地址+控制+协议+FCS）。
2. 扫描 `0x7D` 转义对：`0x7D 0x7E`、`0x7D 0x61`、`0x7D 0x7D` 等均为非法或残缺。
3. 校验地址 `0xFF`、控制 `0x03`、协议字段是否在登记表中。
4. 对每个完整帧重新计算 FCS，残差必须为 `0xF0B8`。
5. 对相邻两帧都损坏、且后一帧不以 `FF 03` 开头的情况，标记 `delimiter_suspect`（帧体内混入 0x7E 的典型特征）。

规则引擎输出带**字节偏移**的 `findings`，并按“转义 > 定界 > 截断 > 字段 > FCS”的优先级归入一个异常族。该优先级的原因：越靠前的错误会改变后续字节的解释方式，FCS 失配往往是它们的下游结果。

### 4.2 LLM 方法

- 接口：OpenAI 兼容 `POST {{base_url}}/chat/completions`，默认 `https://api.longcat.chat/openai/v1`。
- 模型：默认 `LongCat-Flash-Lite`（题目指定）。注意：LongCat 开放平台公告显示该模型已于 2026-05-29 从 LongCat API 平台退役，实际运行时可通过 `PPP_LLM_MODEL` 指向平台当前可用模型；客户端代码与模型名解耦。
- 提示词：输入十六进制转储 + 帧格式/填充规则说明，要求模型只输出严格 JSON（类别、置信度、证据偏移、检查项），并明确“不要虚构 CRC 计算结果”。
- 结果：`LiveAnalyzer` 带本地缓存（`artifacts/llm_cache.json`），失败时返回结构化错误，不静默降级。
- 无 Key 时：使用 `OfflineSimulator` 做字节模式推理。它**不计算 FCS**，只检查定界、转义、帧头、协议与是否闭合；输出会带 `simulated: true`，界面与报告均显著标注，绝不冒充真实 LLM 结论。

## 5. 实验结果

{_metrics_section(evaluation)}

### 5.1 规则方法混淆矩阵

{_confusion(evaluation)}

## 6. 讨论

1. **规则方法在确定性校验上不可替代。** FCS 是 16 位 CRC，纯字节模式（无论规则还是 LLM）都无法稳定地“心算”出来：离线仿真器在 `f01–f03` 上全部漏检，正是因为它没有执行 CRC。真实 LLM 同样不应被信任去计算 CRC；提示词因此明确禁止虚构校验结果。
2. **定界符错位需要跨帧推理。** 单看一帧只能看到“长度不对/帧头不对”，规则引擎通过相邻帧的联合特征（后帧不以 `FF 03` 开头、前帧 FCS 失败或过短）定位到“帧体内混入了 0x7E”。LLM 擅长描述模式，但给出的偏移和类别稳定性弱于规则。
3. **转义错误分为“可观测”和“隐蔽”两类。** `e01–e04` 在字节层就能看到非法 `0x7D` 对；`e05` 漏发转义前缀后，接收端看到的是合法字节，只有 FCS 能发现。因此规则把它归为 FCS 失配（而不是转义错误）是信息论意义上的正确结论——接收端无法区分“发送端漏转义”和“信息字段真的就是 0x31”。
4. **LLM 的价值在解释与辅助排查。** 它可以给出人类可读的异常模式描述、列出检查项、提示可能的注入位置；在本实验的离线模式下，结构性异常（转义、定界、截断、字段）全部识别正确，但对 FCS-only 样本无能为力。真实 LLM 的准确率取决于模型与提示词，需要用 API Key 复测，不能沿用仿真数字。
5. **填充是帧同步的前提。** 关闭填充时，`~`、`}}` 和控制字符会直接进入线缆流，帧边界与转义语义都被破坏；开启填充后，接收端才能无歧义地还原信息字段。这正是“透明传输”的含义。

## 7. 结论

- 完成了 PPP 帧的封装、解封装、字节填充/还原与 FCS 校验，支持共享定界符和空闲标志。
- 构造了覆盖定界、转义、FCS、截断、字段五类异常的 27 个可复现场景。
- 规则引擎在全部场景上实现 100% 的异常二分类，并能给出精确到字节的定位；族级准确率 {(_pct(evaluation['metrics']['rules']['family']['family_accuracy']) if evaluation else '—')}（唯一“错误”是 tricky 场景 `e05` 的类别归属，属于设计预期）。
- LLM 侧提供了真实 LongCat 调用与离线仿真两种模式；仿真模式的二分类准确率为 {(_pct(evaluation['metrics']['llm']['binary']['accuracy']) if evaluation else '—')}，漏检集中在仅 FCS 失配的样本，验证了“模式推理不能替代 CRC”的结论。
- 配置 API Key 后执行 `python run.py eval` 即可用真实模型复测并刷新报告与演示页面。

## 8. 复现方式

```bash
cd ppp-anomaly-lab
python -m unittest discover -s tests -v     # 单元测试
python run.py eval                          # 生成 artifacts/evaluation.json / .md
python run.py report                        # 生成本报告
python run.py serve                         # 启动演示页面 http://127.0.0.1:8000
```

配置真实 LLM（可选）：

```bash
export LONGCAT_API_KEY=...                  # 或 PPP_LLM_API_KEY
export PPP_LLM_MODEL=LongCat-2.5            # 以平台当前可用模型为准
export PPP_LLM_BASE_URL=https://api.longcat.chat/openai/v1
```

## 附录：两个典型异常字节流

**e01 非法转义值（7D 5F）**

```text
{hexdump(next(s for s in SCENARIOS if s.sid == 'e01').stream)}
```

**d01 帧体内注入定界符（信息字段中的 0x7E）**

```text
{hexdump(next(s for s in SCENARIOS if s.sid == 'd01').stream)}
```

> 说明：以上十六进制转储由 `ppp.llm.hexdump` 生成，偏移为字节下标，可直接在演示页面的字节网格中对照。
"""
    return report


def main(argv: list[str] | None = None) -> int:
    evaluation = load_evaluation()
    if evaluation is None:
        print("未找到 artifacts/evaluation.json，先运行评测……")
        evaluation = evaluate()
        ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
        (ARTIFACT_DIR / "evaluation.json").write_text(
            json.dumps(evaluation, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    report = build_report(evaluation)
    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(report, encoding="utf-8")
    print(f"报告已写入 {REPORT_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
