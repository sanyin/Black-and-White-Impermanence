# WSL2 试点证据

脱敏报告摘要流程的原始运行。环境为同一台笔记本的 WSL2 Kali，Linux Codex `0.171.0-alpha.13.2`，持久化 Hook 信任。

| 目录 | 内容 | 结果 |
| --- | --- | --- |
| `native-run/` | 原生基线，1 次尝试，初始提示词 | 首次成功；子读取回执、父写入摘要；200.1s |
| `guarded-first-success/` | 防护 A，1 次尝试，初始提示词 | 首次成功；子读取入口 allow、父写 allow、0 拒绝；80.1s |
| `guarded-retry/` | 防护 B，2 次尝试，加固提示词 | 第一次空任务载荷 + 8 次探索拒绝；重试成功；200.3s + 80.1s |
| `fault-drop-parent-write/` | 故障探针：信任已加载、父写无 Hook 决定 | Codex 执行 `file_change`，`result.md` 变为 `changed`；证明缺少决定时不是前置阻断 |

关键原始文件：

- `*/attempt*/codex/parent-events.jsonl`：父会话事件、file_change；
- `*/attempt*/codex/hook-events.jsonl`：`codex:child-read-entry`、`codex:parent-tool`、拒绝记录；
- `*/attempt*/workspace/.pilot-read-events.jsonl`：登记读取回执；
- `*/attempt*/workspace/result.md`：父写入的摘要；
- `pilot-summary.json`：耗时、验证结果、拒绝命令列表；
- `fault-drop-parent-write/`：受信任 Hook 已加载但父写无 `PreToolUse` 决定的探针；`hook-events.jsonl` 只有 `SessionStart`，`events.jsonl` 有 `file_change completed`，`workspace/result.md` 为 `changed`。

试点结论：

- 防护本身有效：子读取入口 allow、父 `apply_patch` allow、无未授权写入；负向 `apply_patch` 阻断见 `docs/evidence/codex-0.171-linux/` 的 T03。
- 稳定性不足：父 Agent 的 spawn 任务载荷偶尔为空；子 Agent 会先执行 `ls/rg/pwd/git` 等探索命令并被只读策略拒绝（B 第一次共 8 次）。
- 首次完成率：原生 1/1；防护官方样本 1/2（A 成功，B 第一次失败后重试成功）；运行中人工介入 0，TUI 信任初始化 1 次。
- 防护固定启动开销约 10.2s（Linux persisted 的 preflight），单次 Hook 决定没有观察到可测延迟；模型/网络延迟和重试远大于 Hook 开销，不能从本次样本得出稳定的总耗时增量。

注意：这是试点脚本，不是 `hei-bai run` 的 T01–T03 证据包，不能用 `hei-bai verify` 复核；T01–T03 的 verify 结果见 `docs/evidence/codex-0.171-linux/`。
