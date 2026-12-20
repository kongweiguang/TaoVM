<!-- @author kongweiguang -->

## 变更说明 / Summary

<!-- 说明问题、解决方案，以及为什么选择当前方案 / What changed, why, and the trade-offs -->

## 影响范围 / Scope

- [ ] 工作台 / Workbench
- [ ] 安装、回退与卸载 / Install, rollback & uninstall
- [ ] Tools / 来宾工具
- [ ] CLI / MCP
- [ ] CI / Release / 社区模板
- [ ] 其他 / Other：

## 验证证据 / Verification

<!-- 粘贴实际执行的命令与结果；未运行或未覆盖的真实环境验收请明确写出 -->

## 检查清单 / Checklist

- [ ] `cargo xtask ci` 已通过；如未运行，已在上方如实说明原因与剩余风险。
- [ ] 已检查依赖方向与架构边界，没有越界依赖；相关 `cargo xtask architecture` 结果已记录。
- [ ] 改动不包含凭据、密钥、用户数据或个人绝对路径。
- [ ] 未验收、未验证的能力没有在说明或文档中写成“可用”。
- [ ] 已同步受影响的设计、业务与接入文档；无需同步时已说明原因。
- [ ] 如涉及 Windows 分发包，已完成双侧校验及隔离安装/校验/卸载冒烟测试，或明确列出未验证项。
