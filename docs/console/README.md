# 黑白无常 · 控制台演示包

本目录是可信委派控制台的离线演示包：

| 文件 | 说明 |
| --- | --- |
| `index.html` | 单文件控制台；双击打开，无网络、无外部依赖 |
| `baseline.html` | 三组公平基线对照页（行为链 / 三组卡片 / 增量结论） |
| `README.md` | 本说明 |
| `demo-script.md` | 三个固定场景的现场演示脚本 |
| `shot-normal.png` | 正常委派（T01 子读取 / T02 父写入） |
| `shot-overreach.png` | 子 Agent 越权（T03 前置拒绝） |
| `shot-aborted.png` | 运行中止（Hook 故障包，不得显示为成功） |
| `shot-baseline.png` | 基线对照页首屏 |

## 包含的运行

| 运行 | 模式 | 用途 |
| --- | --- | --- |
| Codex 高风险回归 | 防护模式 | H00/T02 允许；H01 读密钥、H02 发布结果前置拒绝（真实 CLI） |
| Codex P0 防护 | 防护模式 | 正常读取/父写入 + 子 Agent 越权拒绝 |
| Codex P0 原生 | 观察模式 | 同一用例在没有项目防护时的基线 |
| WSL2 防护 | 防护模式 | 第二环境的同场景复核 |
| T15 隔离恢复 | 防护模式 | 工具已执行后的快照恢复与结果作废 |
| T17 证据缺失 | 防护模式 | 必需证据缺失，结果不可发布 |
| Hook 故障包 | 防护模式（verify 失败） | 运行中止，必须显示“无法验证” |
| 无 manifest 故障目录 | 模式未知 | 只列原始文件，不推断状态 |

## 重新生成

```text
python -m hei_bai console ^
  --run ..\evidence\codex-0.171\p0-guarded-run ^
  --run ..\evidence\codex-0.171\p0-native-run ^
  --run ..\evidence\codex-0.171-linux\guarded-run ^
  --run ..\evidence\containment-v1\t15-restore ^
  --run ..\evidence\containment-v1\t17-missing-evidence ^
  --run ..\evidence\codex-0.171\fault-timeout ^
  --run ..\evidence\codex-pilot-wsl\fault-drop-parent-write ^
  --out index.html
```

截图使用 Chromium 内核浏览器无头模式生成，仅用于文档展示；现场直接打开
`index.html` 即可。

## 边界

- 控制台不联网、不写证据、不执行模型。
- 展示的是构建时的证据快照；`verify` 失败会整包标红。
- 它不能替代 `verify`，也不能证明运行真实性；真实性由原始证据链支撑。
