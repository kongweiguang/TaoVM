// @author kongweiguang

//! Request payloads shared by the CLI and the MCP server.
//!
//! The same struct is serialized by the CLI and deserialized by the manager, and
//! it also defines the MCP tool input schema. That is deliberate: a field cannot
//! be accepted on one surface and silently dropped on the other, and
//! `deny_unknown_fields` turns a misspelled field into an explicit error instead
//! of an ignored argument.
//!
//! Fields that would need a separate user confirmation (shared folders, firmware
//! selection, disk replacement) are absent from these types. The refusal is
//! structural: there is nothing to send, so there is nothing to bypass.

use serde::{Deserialize, Serialize};

/// Reference to one machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmRefArgs {
    pub vm_id: String,
}

/// Create a machine configuration. No install task is created and nothing runs.
///
/// `guest_arch` defaults to the first-class architecture of the family (x86_64
/// for Windows/Linux, ARM64 for macOS). The domain still validates the pair, so a
/// macOS/x86_64 request is refused there rather than silently adjusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateVmArgs {
    pub name: String,
    pub guest_family: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_count: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_gib: Option<u64>,
}

/// Edit immediate or next-start fields. At least one field must be present.
///
/// `expected_revision` is the compare-and-swap guard: when omitted the manager
/// reads the current revision first, which still goes through the same use case
/// and can fail with `STALE_REVISION` if another writer gets there first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateVmArgs {
    pub vm_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_count: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_gib: Option<u64>,
}

impl UpdateVmArgs {
    /// Whether the caller actually asked for a change. An empty edit is refused
    /// instead of being recorded as a successful no-op.
    pub fn has_change(&self) -> bool {
        self.name.is_some()
            || self.description.is_some()
            || self.cpu_count.is_some()
            || self.memory_mib.is_some()
            || self.disk_gib.is_some()
    }
}

/// Start one saved machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartVmArgs {
    pub vm_id: String,
    /// Revision the caller believes is current. Omitted means "read it now"; the
    /// use case still rejects a concurrent edit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<u64>,
}

/// Stop one machine. The generation pins the exact session; a stale caller must
/// not stop a later boot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StopVmArgs {
    pub vm_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_generation: Option<u64>,
}

/// List tasks, optionally only one machine's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskListArgs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_id: Option<String>,
}

/// One task inside one machine. Task ids are machine-scoped, so both are required
/// and there is no global task lookup that could confuse two machines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskRefArgs {
    pub vm_id: String,
    pub task_id: String,
}

/// Request cancellation of one task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskCancelArgs {
    pub vm_id: String,
    pub task_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<u64>,
}

/// Decode an operation argument object, mapping serde's message to the documented
/// `INVALID_REQUEST` code.
///
/// Used by the manager for every request, so a malformed payload from any client
/// produces the same error text and never reaches a use case with defaults.
pub fn decode<T>(args: serde_json::Value) -> Result<T, crate::ControlError>
where
    T: serde::de::DeserializeOwned,
{
    let args = match args {
        serde_json::Value::Null => serde_json::Value::Object(Default::default()),
        other => other,
    };
    serde_json::from_value(args).map_err(|error| {
        crate::ControlError::invalid(format!("请求参数不正确：{error}"))
            .with_hint("字段名与类型必须与控制接口文档一致；多余的字段会被拒绝")
    })
}

/// Encode arguments for a request. `Null` is kept for operations without fields
/// so the wire stays small and the manager can treat both forms the same way.
pub fn encode<T>(args: &T) -> serde_json::Value
where
    T: Serialize,
{
    serde_json::to_value(args).unwrap_or(serde_json::Value::Null)
}

/// Reject any payload for an operation that takes no fields.
///
/// Without this, an accidental `vm_list` with `{"include_secret": true}` would be
/// silently ignored, which trains callers to believe an argument was honoured.
pub fn decode_empty(args: serde_json::Value) -> Result<(), crate::ControlError> {
    match args {
        serde_json::Value::Null => Ok(()),
        serde_json::Value::Object(map) if map.is_empty() => Ok(()),
        _ => Err(crate::ControlError::invalid(
            "该操作不接受参数；字段会被拒绝而不是忽略",
        )),
    }
}
