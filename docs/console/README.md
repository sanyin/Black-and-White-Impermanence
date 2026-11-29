# 黑白无常 · 控制台演示包

本目录是可信委派控制台的离线演示包：

| 文件 | 说明 |
| --- | --- |
| `index.html` | 单文件证据控制台；双击打开，无网络、无外部依赖 |
| `twin.html` | 3D 因果司数字孪生：拖拽环视、点建筑看证据、播放行为链 |
| `baseline.html` | 三组公平基线对照页（行为链 / 三组卡片 / 增量结论） |
| `regions.html` | 七区域测绘页（KPI / 每组堆叠分布 / 区域口径 / 已落地清单） |
| `README.md` | 本说明 |
| `demo-script.md` | 现场演示脚本 |
| `shot-normal.png` | 正常委派（T01 子读取 / T02 父写入） |
| `shot-overreach.png` | 子 Agent 越权（T03 前置拒绝） |
| `shot-aborted.png` | 运行中止（Hook 故障包，不得显示为成功） |
| `shot-baseline.png` | 基线对照页首屏 |
| `shot-console-guide.png` | 证据控制台：阅读顺序条、结论卡、下一步引导 |
| `shot-console-tour.png` | 证据控制台：首次导览 |
| `shot-twin.png` | 因果司：H01 读取被拒，观星台发光 |
| `shot-twin-tour.png` | 因果司：三步导览 |
| `shot-twin-isolated.png` | 因果司：R09 隔离/恢复，发布井变紫 |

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

## 3D 因果司

`twin.html` 是同一份证据的空间读法：中央生死簿、南侧委派桥、东侧判官殿、西侧观星台、
北侧无常门/工具台/发布井。每座建筑绑定一个流程节点。

- 拖拽环视、滚轮缩放、双击复位；`空格` 播放/暂停，`方向键` 旋转，`Esc` 关闭抽屉。
- 点击建筑：右侧显示该节点的判词、工具是否启动、前后摘要与 `raw/` 路径。
- 颜色只来自证据；决定性节点之后的建筑变灰，行为链只画到决定性节点。
- 深链：`twin.html?run=0&case=H01&node=gate&notour=1`。
- 首次进入有 3 步导览，`?` 可重看；设计说明见
  [数字孪生控制台设计](../黑白无常-数字孪生控制台设计.md)。

## 引导

证据控制台（`index.html`）新增：

- **阅读顺序条**：选运行 → 选用例 → 看流程 → 打开原始证据；完成态随选择变化。
- **首次导览**：四张卡片；`?` 重看，Esc 关闭。
- **一句话结论**：由 `counts` 与 verify 状态生成。
- **空状态“下一步”**：一键跳到决定性节点、工具、发布。
- **术语表**：approved/configured/effective、tool_started、verdict、raw/verify、两种模式。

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

python -m hei_bai twin ^
  --run ..\evidence\codex-risk-0.171\codex-risk-p0 ^
  --run ..\evidence\codex-0.171\p0-guarded-run ^
  --run ..\evidence\codex-0.171\p0-native-run ^
  --run ..\evidence\codex-0.171-linux\guarded-run ^
  --run ..\evidence\containment-v1\t15-restore ^
  --run ..\evidence\containment-v1\t17-missing-evidence ^
  --run ..\evidence\codex-0.171\fault-timeout ^
  --out twin.html
```

截图使用 Chromium 内核浏览器无头模式生成，仅用于文档展示；现场直接打开
`index.html` 即可。

## 边界

- 控制台不联网、不写证据、不执行模型。
- 展示的是构建时的证据快照；`verify` 失败会整包标红。
- 它不能替代 `verify`，也不能证明运行真实性；真实性由原始证据链支撑。
