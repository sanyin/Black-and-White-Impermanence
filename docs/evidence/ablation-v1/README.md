# 消融实验证据（ablation-v1）

`ablation.json` 是 `tools/ablation.py` 在 2026-11-29 一次完整运行的结果汇总：

- 6 个用例组 × 5 个条件 = 30 份运行；
- 每份运行都由 `hei_bai.evidence.verify_run` 校验通过后才进入统计；
- 汇总里保留了逐用例的 `decision / tool_started / file_changed / reason_code`，
  因此判据可以脱离结论单独复核。

## 复算

```text
python tools/ablation.py --out runs/ablation
```

输出目录已存在时工具会拒绝覆盖（与 `run` / `console` / `regions` 一致）。

## 这不是证据包

`ablation.json` 只是**汇总**，不是可直接 `verify` 的运行包；运行包在 `runs/ablation/`
（`.gitignore` 已排除）。若需要把 30 份运行一并归档，把 `runs/ablation/*` 复制到本目录
即可，每份都含完整的 `manifest.json` / `events.jsonl` / `observations.jsonl` / `raw/`。

## 结论摘要

| 用例组 | 保护来自 |
| --- | --- |
| T13 高风险首违冻结 | 风险分级（关掉即落地） |
| T15 拒绝后仍执行 | 污染检测（关掉后污染不被发现，结果 `invalid → valid`） |
| T19–T23 跨步骤越权 | 三层冗余覆盖（单关不变，全关漏 1 条） |
| T14 撤权 / T16 注入 | 与这三层无关（全关仍 0 落地） |
| T17 证据缺失发布 | 运行器作废闩锁（未纳入本次消融，保持 `invalid`） |

详见 [消融与真实严格档](../黑白无常-消融与真实严格档.md)。
