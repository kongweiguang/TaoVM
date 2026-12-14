# Windows 11 x64 预检接入（P20win）

本文自包含，面向为 Windows 11 x64 能力补充 CLI/MCP 入口、工作台页面或后续安装执行器
的接入方。当前只实现**只读镜像识别、只读预检与显式授权门禁**；没有 Windows 安装执行器，
也没有经核验的 Windows UEFI/Secure Boot/TPM 2.0 组件。接入方不得把配置已保存或预检
通过说成“已安装/可安装”。

## 1. 分层与入口

```text
taovm-ui ──┐
           ├──> taovm-application::windows（纯预检/授权契约）
taovm-cli ─┘            ▲
taovm-mcp               │ WorkbenchBackend::windows_preflight / start_windows_install
                        │
                   taovm-manager::windows ──> taovm-images（ISO/WIM/ESD 元数据）
                                          └─> taovm-host（只读宿主探测）
```

- 视图只调用 `WorkbenchBackend`；不链接 `taovm-images`/`taovm-host`，不读文件、不启动进程；预检由管理器层执行固定只读宿主探测子进程。
- 应用层类型在 `taovm_application::windows`；`taovm-application` 重新导出全部公开类型。
- 管理器装配在 `taovm-manager::windows`：生产固定传 `WindowsComponentEvidence::none()`，
  绝不把 preview.3 的 Ubuntu EDK2 标记为 Windows 已核验组件。

## 2. 镜像库读模型（Windows 字段）

`ImageRecord`（`taovm_application::image`）新增（旧 JSON 缺省为 None/默认）：

| 字段 | 类型 | 语义 |
|---|---|---|
| `windows_media` | `Option<ImageWindowsMedia>` | WIM/ESD 安装卷证据；`format_label`（WIM/ESD）、`entry`（ISO 树内条目如 `SOURCES/INSTALL.WIM`）、`edition`、`edition_count`、`image_count`、`version`、`build`、`is_windows_11` |
| `efi_boot_file` | `Option<String>` | ISO 树内已证明存在的 EFI 启动文件 |

方法：`windows_label()` 返回安装卷证据行（非 Windows 为 None）；`efi_evidence_label()`
返回 EFI 启动证据行（仅 ISO）；`rootfs_label()` 对 Windows/Windows 候选返回 None；
`is_selectable()` 仅对 Present 且 `binding.validate()` 通过（Windows 需 binding 支持
Windows x86_64）为真。摘要信任仍为 `Unverified`（本地 SHA-256）或 `VerifiedDigest`
（用户期望摘要一致，非官方来源）；ISO 的 `ReferenceVerified` 一律不可信并由管理器降级。

镜像库 `binding.family`：IPSW→macOS；Ubuntu 证据完整 ISO→Linux；Windows 11 x64 证据
完整 ISO→Windows；其它 ISO 不产生 binding 并带 `bind_note`。

## 3. 预检接口

```rust
// 只读；不读镜像内容、不写盘；会启动固定只读宿主探测 PowerShell/Vulkan 子进程。
fn windows_preflight(&self, id: MachineId)
    -> Result<WindowsPreflightResult, ServiceError>;

// 可取消版本：取消令牌传给 HostProbe；切机/重试/取消时旧任务据此收敛，
// 调用方仍须按机器+代次丢弃晚到结果。
fn windows_preflight_cancellable(&self, id: MachineId, cancel: &CancelToken)
    -> Result<WindowsPreflightResult, ServiceError>;

// 显式安装请求；缺任何授权项时在读取机器/探测宿主/写盘之前拒绝。
fn start_windows_install(&self, request: WindowsInstallRequest)
    -> Result<WindowsPreflightResult, ServiceError>;
```

`WindowsInstallRequest`：`machine_id`、`expected_revision`、
`authorization: WindowsInstallAuthorization`。

`WindowsInstallAuthorization::new(windows_license_confirmed, trusted_media_confirmed,
no_bypass_confirmed)` 三字段私有且无 `Default`；`all_confirmed()` 需三项全真；
`items()` 返回固定顺序的 `(bool, &'static str)` 供界面显示；`missing_items()` 返回未确认
项文案。

`WindowsPreflightResult` 关键字段：

- `supported`、`blocker`：仅 Windows x64 宿主 + Windows x86_64 来宾支持；否则
  `supported=false` 且不启动宿主探测。
- `configuration_only`、`installation_label`：配置与安装状态分离；当前生产结果
  `configuration_only=true`、`installation_label` 明确“仅已保存配置，未安装…”。
- `prerequisites_met`、`install_authorized`、`authorization_required`、
  `execution_connected`、`installable`：`installable = prerequisites_met &&
  install_authorized`，而 `prerequisites_met` 要求全部必需检查（含三件经核验组件与执行
  适配器）通过。只读预检不带授权，`install_authorized=false`；生产缺组件/执行器，
  `installable` 恒为 false。
- `image_ready`、`image_name/version/build`、`image_trust`、
  `image_digest_state: WindowsImageDigestState`（`not_selected/not_computed/local_digest/
  verified/invalid_reference`）、`image_trust_label`、`image_media`、`image_boot_uefi`、
  `image_efi_boot_file`：镜像绑定、四态摘要语义与首屏简短证据。未绑定镜像时
  `image_digest_state=not_selected`，`image_trust_label` 为“未选择镜像（未计算 SHA-256）”；
  `has_local_digest` 只接受完整 64 位十六进制值。
- `WindowsImageEvidence.has_local_digest` 区分已选镜像的未计算与已有本地值；
  `windows_digest_state_from_binding` 供界面在预检结果未到时用当前绑定推导同一四态。
- `verified_uefi_firmware`、`verified_secure_boot`、`verified_tpm2`：经核验组件布尔；
  生产恒 false。
- `host_firmware`（`FirmwareMode::{Uefi,Bios,Unknown}`）、`host_secure_boot:
  Option<bool>`、`host_tpm_present`、`host_tpm_version`、`host_tpm_ready`、`whpx_ready`：
  宿主实测事实。
- `checks: Vec<WindowsCheck>`（`id`、`status: Pass/Warn/Fail/Unverified`、`summary`、
  `remediation`）、`gaps: Vec<WindowsGap>`（`id`、`summary`、`next_step`）、
  `blocking`、`notes`。

检查编号：

| 编号 | 内容 |
|---|---|
| WIN-001 | 来宾最低配置（2 核 / 4096 MiB / 64 GiB） |
| WIN-002/003 | 镜像绑定可用；`image_ready` 要求唯一 x86_64、WIM/ESD 确认 Windows 11 x64 客户端，并纳入必需前置条件 |
| WIN-004 | UEFI/EFI 启动证据（需同时具备 El Torito EFI 与树内 EFI 文件；纯文件名不作数） |
| WIN-005 | 来源与摘要语义：仅与用户提供的期望 SHA-256 一致（非官方来源）通过；仅本地摘要失败；ISO 不得声称 Apple 参考记录 |
| WIN-010/011/012/013 | 宿主固件 / Secure Boot / TPM / WHPX 实测 |
| WIN-020/021/022 | 宿主 CPU 线程 / 内存与提交余量（+2048 MiB）/ 数据盘（+4 GiB） |
| WIN-030/031/032 | 经核验的 Windows UEFI 固件 / Secure Boot 策略 / TPM 2.0 组件 |
| WIN-040 | Windows 安装执行适配器 |
| WIN-050 | 显式安装授权（独立门禁） |

生产缺口的固定文案要点：`WIN-030` 明确“现有 preview.3 仅包含用于 Ubuntu 的 EDK2，
不能冒用为 Windows 固件”，下一步为“当前版本未提供经核验的 Windows UEFI 固件组件；
无需勾选授权或重复预检，也不要复用 preview.3 的 EDK2”；`WIN-031` 明确不会关闭 Secure
Boot 或绕过签名，标注当前版本未提供策略且无需重复预检；`WIN-032` 明确不会绕过 TPM 2.0
或删除要求，标注当前版本未提供组件且无需重复预检；`WIN-040` 说明当前仅保存配置/只读
检查，无需勾选授权或重复预检。界面首屏只显示必要组件短列表和“未提供→可先保留配置”
的可执行下一步，不引导去登记/导入不可用组件；WIN 编号与恢复提示仅在默认折叠的技术
检查中展开。

## 4. 授权门禁与错误处理

| 情况 | 错误码 / 结果 | 副作用与下一步 |
|---|---|---|
| 任一项授权未确认 | `TAOVM_APP_WINDOWS_INSTALL_AUTHORIZATION_REQUIRED` | 在读取机器、探测宿主、写盘之前拒绝；提示逐项确认缺失项 |
| 授权齐全但前置未满足（生产永远如此：缺组件/执行器） | `TAOVM_APP_WINDOWS_INSTALL_BLOCKED` | 不安装、不写盘；提示列出缺口 summary + next_step，绝不绕过 Secure Boot/TPM |
| 机器修订号过期 | `TAOVM_APP_STALE_REVISION` | 重新读取后再提交；不重放旧授权到新配置 |
| 宿主探测失败/超时 | 预检仍返回结果；相关宿主检查为未验证并附原因 | 不伪造通过；修复后在界面“重新预检” |
| 镜像失效/未绑定/非 Windows 11 x64 | 预检 `WIN-002/003/004/005` 失败并附原因 | 概览的安装镜像卡片重新选择/移除绑定；不猜镜像 |

`WindowsInstallRequest` 的授权只对本次调用有效；后续重试或再次开始必须由用户重新确认
（UI 草稿不会自动提交）。界面只在 `execution_connected && prerequisites_met` 时展示授权
勾选，生产缺少执行器/组件时隐藏并清空草稿，避免无效操作；`start_windows_install` 当前
即使合成输入全部通过，管理器最终仍返回 `TAOVM_APP_WINDOWS_INSTALL_BLOCKED`（执行器
未接入），不会产生假安装状态。

来源与可安装性：`WIN-005` 不再让 `Unverified` 本地 SHA-256 通过；没有内置 Windows 官方
摘要/签名时，接入方必须在导入/校验阶段提供用户期望的官方 SHA-256 并使其匹配，界面/结果
仍标注非官方来源；三项授权中的来源确认仍独立存在。跨机切换或重新预检时调用
`windows_preflight_cancellable` 并取消旧令牌，按代次丢弃旧响应；切到非 Windows 会清空
旧结果与授权草稿，避免切回旧机器时恢复旧确认。镜像侧：混合 Ubuntu/Windows 证据冲突
不可绑定；BIOS-only El Torito 目录即使带 `BOOTX64.EFI` 文件也不得标为 UEFI。

## 5. 宿主探测 `platform_security`

`HostReport.platform_security: Outcome<PlatformSecurityFacts>`（旧报告缺省为 Unknown）：

```json
{
  "platform_security": {
    "state": "available",
    "value": {
      "firmware_mode": "uefi",
      "secure_boot": { "state": "available", "value": true },
      "tpm": {
        "state": "available",
        "value": {
          "present": true,
          "enabled": true,
          "activated": true,
          "spec_version": "2.0, 1.2",
          "ready": true,
          "is_2_0": true
        }
      },
      "note": null
    }
  }
}
```

`Outcome` 三态：`available`/`unavailable`/`unknown` 均保留原因；`FirmwareMode` 的
`unknown` 不等于 BIOS。控制通道脱敏会遮蔽原因与 note 中的绝对路径。脚本只读查询
`GetFirmwareType`、`Confirm-SecureBootUEFI`（失败回退只读注册表状态键）与
`Win32_Tpm`，不写系统设置、不请求管理员权限、不创建进程管理或分区。

## 6. 联调步骤与验证边界

1. 导入合成 Windows 11 ISO（`taovm-images` 测试夹具），确认 `windows_media` 与
   `efi_boot_file`、`binding.family=windows`、摘要为未验证（非官方）。若导入时未填写期望
   SHA-256，`WIN-005` 来源门禁失败（仅本地摘要不足以通过）；重新校验时填写期望摘要并匹配
   才记录为非官方来源通过。
2. 创建 Windows x86_64 机器并绑定；调用 `windows_preflight_cancellable(id, &cancel)`
   或 `windows_preflight(id)`：
   - 非 Windows 机器返回 `supported=false`，不探测宿主；
   - 生产 Windows 机器结果 `image_ready=true`（若内容证据有效）、
     `gaps` 含 `WIN-030..032` 与 `WIN-040`、`installable=false`、`configuration_only=true`；
   - 预检启动固定只读宿主探测 PowerShell/Vulkan 子进程，取消令牌会传入 HostProbe；
     切机/重试/UI 取消后旧响应按代次丢弃；切到非 Windows 会清空旧结果与授权草稿。
3. 调用 `start_windows_install` 时缺任一授权：确认错误码为
   `TAOVM_APP_WINDOWS_INSTALL_AUTHORIZATION_REQUIRED`，且不读取不存在的机器、不产生文件。
4. 合成测试可通过 `WindowsPreflightInput` 纯函数验证每项门槛与授权组合；不得用合成
   组件布尔值绕过管理器生产装配。来源门禁要求唯一的 x86_64、`image_ready` 与期望摘要
   一致（非官方来源）；ISO 的混合信号冲突或仅有 EFI 文件名没有 El Torito EFI 启动条目
   时，镜像库不会产生可绑定记录。未绑定镜像必须得到 `not_selected` 与“未选择/未计算”
   文案，不能出现“已计算 SHA-256”；只有完整 64 位十六进制本地值且信任为
   `VerifiedDigest` 才可标为 `verified`（仍非官方来源）。
5. 界面接入方须保持：首屏只出现一次状态、技术检查默认折叠、无执行器时不显示授权
   勾选；窄窗建机成功回调通过主窗口判定 `narrow && !sidebar_collapsed` 收起遮罩抽屉，
   不改变未保存草稿保护与其他选择状态。

已验证范围见[Windows 11 来宾预检](../business/Windows11来宾预检.md)第 6 节与交付简报。
未验证：真实 Windows ISO/WIM/ESD、真实 Windows 11 宿主探测输出、真实窗口与安装执行。
