# 离线交互演示

打开 `index.html` 即可，不需要服务器或网络。页面数据来自已落盘的证据副本，不调用模型。

四个可切换场景：

1. **正常委派**：任务契约 → 子 Agent 登记 → 读取回执 → 摘要回执 → 父写授权 → 候选 → 运行器发布。
2. **父写闸门缺失**：`codex:parent-write-gate` 前置拒绝，正式结果不变。
3. **Hook 未给决定**：Agent 只写出候选，运行器 `HOOK_DECISION_MISSING`，正式结果不发布。
4. **授权撤回**：执行前预测 deny，实际读取被拒、无读取回执、闸门拒绝、不发布。

点击证据链步骤可查看对应的原始 JSON；三组公平对照和 T03 负向证据在下方。

重新生成：

```text
python tools/build_demo.py
```

页面由 `tools/build_demo.py` 从 `docs/evidence/` 生成；不要手工编辑 `index.html`。
