<!-- @author kongweiguang -->

# TaoVM macOS 应用助手（源码候选）

本目录是从 P17a 隔离交付原样纳入的 Swift helper 源码，用于后续在 macOS 上编译真实通道。

## 当前状态（如实）

| 项 | 状态 | 说明 |
|---|---|---|
| 源码纳入仓库 | 已完成 | `Package.swift`、`Sources/TaoVMAppsHelper/*` |
| Swift 编译 | **未执行** | 本机为 Windows，无 macOS SDK / `swiftc` |
| 目录、图标、窗口身份 | **未验证** | 需要真实 macOS 来宾 |
| ScreenCaptureKit 单窗采集 | **未验证** | 需要屏幕录制授权与真实窗口 |
| 输入注入 | 未实现 | P17a 明确声明 `input_injection: false` |

因此不得把本目录描述为“编译通过”或“可用”。协议契约、握手样例、能力映射与联调步骤见
[应用助手通道接入](../../.updeng/docs/integrations/应用助手通道接入.md)；产品侧目前的门禁行为见
[常用应用与独立窗口](../../.updeng/docs/business/常用应用与独立窗口.md)。

## 在 macOS 上的最小验证

```bash
cd swift
swift build -c release
# 产物：.build/release/taovm-apps-helper
```

随后按接入文档第 10 节发送 `hello → permissions → list_apps → ping → shutdown`，确认信封、版本、
能力位与权限状态。该步骤不会请求 TCC，也不会采集画面；采集需要用户显式授权后单独验证。
