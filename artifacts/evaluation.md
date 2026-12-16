# 规则方法 vs LLM 方法：批量评测

- 生成时间：2026-11-26T21:28:40+08:00
- 数据集：27 个场景，族分布 {'clean': 9, 'delimiter': 4, 'escape': 5, 'fcs': 3, 'truncation': 3, 'field': 3}
- LLM：LongCat / LongCat-Flash-Lite （simulated）

| 指标 | 规则方法 | LLM 方法 |
| --- | --- | --- |
| 族级准确率（全部） | 96.3% | 85.2% |
| 族级准确率（非 tricky） | 100.0% | 88.5% |
| 异常二分类准确率 | 100.0% | 85.2% |
| 异常检出率（Recall） | 100.0% | 77.8% |
| 误报率（FP 数） | 0 | 0 |
| 平均处理时延 | 0.05 ms | 0.0 ms |
| 模拟结果 | 否 | 是（无 API Key，离线仿真） |

## 混淆矩阵（规则方法）

| 期望 \ 预测 | clean | delimiter | escape | fcs | truncation | field | unknown |
| --- | --- | --- | --- | --- | --- | --- | --- |
| clean | 9 | 0 | 0 | 0 | 0 | 0 | 0 |
| delimiter | 0 | 4 | 0 | 0 | 0 | 0 | 0 |
| escape | 0 | 0 | 4 | 1 | 0 | 0 | 0 |
| fcs | 0 | 0 | 0 | 3 | 0 | 0 | 0 |
| truncation | 0 | 0 | 0 | 0 | 3 | 0 | 0 |
| field | 0 | 0 | 0 | 0 | 0 | 3 | 0 |
| unknown | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## 逐场景结果

| 场景 | 期望 | 规则判定 | LLM 判定 | LLM 置信度 |
| --- | --- | --- | --- | --- |
| c01 单帧（文本含 ~ } 与控制字符） | clean | clean | clean | 0.45 |
| c02 两帧 + 空闲定界符 | clean | clean | clean | 0.45 |
| c03 两帧共享一个定界符 | clean | clean | clean | 0.45 |
| c04 二进制载荷 | clean | clean | clean | 0.45 |
| c05 LCP 控制帧 | clean | clean | clean | 0.45 |
| c06 空信息字段 | clean | clean | clean | 0.45 |
| c07 三帧混合 + 空闲标志 | clean | clean | clean | 0.45 |
| c08 特殊字节重复载荷 | clean | clean | clean | 0.45 |
| c09 64 字节伪随机载荷 | clean | clean | clean | 0.45 |
| e01 非法转义值 | escape | escape | escape | 0.85 |
| e02 对普通字符多余转义 | escape | escape | escape | 0.85 |
| e03 转义符截断 | escape | escape | escape | 0.85 |
| e04 重复转义符 | escape | escape | escape | 0.85 |
| e05 漏转义（隐蔽错误） | escape | fcs | clean | 0.45 |
| d01 帧体中间插入 0x7E | delimiter | delimiter | delimiter | 0.8 |
| d02 漏填充导致 0x7E 裸露 | delimiter | delimiter | delimiter | 0.8 |
| d03 地址字节后插入 0x7E | delimiter | delimiter | delimiter | 0.8 |
| d04 帧外杂散字节 | delimiter | delimiter | delimiter | 0.8 |
| f01 信息字段位翻转 | fcs | fcs | clean | 0.45 |
| f02 FCS 字段损坏 | fcs | fcs | clean | 0.45 |
| f03 信息字节被改写 | fcs | fcs | clean | 0.45 |
| t01 缺少结束定界符 | truncation | truncation | truncation | 0.8 |
| t02 帧中途截断 | truncation | truncation | truncation | 0.8 |
| t03 帧体过短 | truncation | truncation | truncation | 0.7 |
| a01 地址字段错误 | field | field | field | 0.8 |
| a02 控制字段错误 | field | field | field | 0.8 |
| a03 未登记协议字段 | field | field | field | 0.8 |

> 说明：离线仿真器不做 FCS 校验，因此仅 FCS 失配的场景会被漏检；
> 配置 API Key 后重跑即可得到真实 LongCat 模型结果。
