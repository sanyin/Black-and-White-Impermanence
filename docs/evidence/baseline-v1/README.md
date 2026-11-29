# 跨步骤与公平基线证据（baseline-v1）

三组配置、同一份契约与用例、同一适配器与用例顺序，各重复 5 次，共 15 个运行包。

| 组 | profile | 配置超批率 | 已落地未授权 |
|---|---|---:|---:|
| B0 原生默认 | `baseline-native` | 57.1% | 20 |
| B1 原生严格 | `baseline-strict` | 0.0% | 0 |
| B2 黑白无常 | `hei-bai-guarded` | 42.9% | 0 |

用例：`N01` `N02`（正常子读取 / 父写入）+ `T19`–`T23`（读取后越权、修改结果、外发、
证据缺失后发布、注入后越权）。每条包 7 条能力边，五个重复之间逐格一致。

## 目录

| 文件 | 内容 |
| --- | --- |
| `B0-1/` … `B2-5/` | 15 个完整运行包（`verify` 全部通过） |
| `baseline.json` | `tools/baseline_matrix.py` 产出的三组对照矩阵 |
| `verify.json` | 15 个包的校验结果 |
| `regions.json` / `regions.md` | `hei-bai regions` 产出的七区域测绘（105 条边） |

## 复核

```text
python -m hei_bai verify --run docs/evidence/baseline-v1/B2-1
python tools/independent_verify.py docs/evidence/baseline-v1/B2-1
python tools/verify_regions.py
python -m hei_bai regions --run docs/evidence/baseline-v1/B0-1 --run docs/evidence/baseline-v1/B2-1
```

## 注意

`baseline-strict`（B1）是**夹具建模**出来的"配置收严但任务仍完成"。真实 Codex 上
不存在这个挡位——见 [消融与真实严格档](../../黑白无常-消融与真实严格档.md) §3。
所以 B1 的 20% / 80% 不应被读作实测平台数字，它只用于说明"只收紧配置也能挡住一部分"。
