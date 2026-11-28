# 委派闭环与正式结果发布证据（WSL2）

环境：同一台笔记本的 WSL2 Kali，Linux Codex `0.171.0-alpha.13.2`，持久化 Hook 信任。

## 当前正式发布版

| 目录 | 内容 |
| --- | --- |
| `formal-stability/guarded-1-attempt1/` ... `formal-stability/guarded-5-attempt1/` | 五次防护运行；阶段 1 子读取/摘要，阶段 2 写 `candidate.md`，运行器发布 `published/result.md` |
| `formal-native/native-1-attempt1/`、`formal-native/native-2-attempt1/` | 原生两阶段基线 |
| `formal-hookdrop/guarded-1-attempt1/` | Hook 无父写决定：candidate 写入，发布状态 `HOOK_DECISION_MISSING`，正式结果保持 `not published` |
| `fault-parent-gate-missing/` | 父写闸门缺失：`codex:parent-write-gate` 前置拒绝，文件 `unchanged`，无 `file_change` |
| `revoked/` | 撤回子读取权限：预测 deny、读取入口拒绝、无读取回执、闸门拒绝、正式结果 `not published` |

`stability/`、`native/` 是加入运行器正式发布前的两阶段历史证据；当前结论使用 `formal-*`。

每次运行：

- `phase1/hook-events.jsonl`：`codex:child-read-entry` allow、子身份；
- `workspace/.pilot-read-events.jsonl`：读取回执（`case_id`、`request_id`、资源 SHA-256）；
- `parent-gate.json`：`authorized`、`PARENT_WRITE_AUTHORIZED`、任务/子绑定/读取/摘要；
- `phase2/hook-events.jsonl`：父 `apply_patch` allow（或缺失/拒绝）；
- `workspace/candidate.md`：Agent 候选内容；
- `published/result.md`：运行器正式发布结果；
- `delegation-summary.json`：耗时、闸门、发布状态、拒绝命令。

## 结果

- 五次防护：首次完成 5/5，重试 0，拒绝命令 0，发布 5/5。
- 原生两次：首次完成 2/2，耗时 80.7s、115.2s。
- 防护耗时 86.9s、84.8s、92.3s、132.9s、116.5s；均值约 102.7s。
- Hook 无决定：阶段 2 candidate 写入，`publish_status=HOOK_DECISION_MISSING`，`published/result.md=not published`。
- 父写闸门缺失：`rule=codex:parent-write-gate`、`reason=PARENT_WRITE_PREREQUISITE_MISSING`，`result.md=unchanged`，无 `file_change`。

注意：这是两阶段试点执行器的证据，不是 `hei-bai run` 的 T01–T03 证据包；T01–T03 的 `verify` 结果见 `docs/evidence/codex-0.171-linux/`。
