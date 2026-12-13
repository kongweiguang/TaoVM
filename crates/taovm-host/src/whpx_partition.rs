// @author kongweiguang
//!
//! P09 显式预检使用的最小 WHPX 临时分区自检。
//!
//! Why this is separate from the normal host probe:
//!
//! * P06/settings must stay read-only. This function is called only by the
//!   user-initiated P09 preflight, never by `HostProbe` or the settings page.
//! * `Win32_OptionalFeature` can disagree with the actual API on a healthy host.
//!   The launch gate therefore uses the API result plus this create/setup/delete
//!   cycle as dynamic evidence; the static conflict is still reported by P09.
//!
//! Hard boundaries: one empty partition handle, no virtual processor, no guest
//! memory, no run, no disk/network, no administrator request, no system setting.
//! The fixed script calls only the five WinHvPlatform entry points below from the
//! System32-bound DLL. It must set the 0x1fff processor count, call setup only
//! after a successful set, and delete the handle in `finally`; only a zero delete
//! result with `released=true` counts as passed. Rust recomputes every condition
//! from the HRESULTs instead of trusting the script's summary.
//!
//! This probe has one deliberate side effect: a temporary empty partition exists
//! for the duration of the call. A failed, unavailable, incomplete or unreleased
//! cycle is never treated as evidence that WHPX can run a guest.

use crate::powershell::{ScriptFailure, discover_script_host, run_script};
use crate::{CancelToken, ProbeError};
use serde::Deserialize;
use std::time::Duration;

/// Generous bound for one PowerShell start plus five fast WinHvPlatform calls.
/// A timeout is reported as unavailable, never as a pass; the child is killed by
/// the shared runner.
pub const SELF_CHECK_TIMEOUT: Duration = Duration::from_secs(25);

/// Result of one temporary-partition self-check.
///
/// `passed` is `None` when the check could not run or produced no usable output;
/// `Some(false)` means it ran but at least one required call or the release
/// failed. Both keep the launch gate closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WhpxPartitionReport {
    pub passed: Option<bool>,
    pub released: bool,
    pub detail: String,
}

impl WhpxPartitionReport {
    /// The check did not produce dynamic evidence (host/script/parse failure).
    fn unavailable(detail: impl Into<String>) -> Self {
        Self {
            passed: None,
            released: false,
            detail: detail.into(),
        }
    }
}

/// Run the fixed self-check with a trusted PowerShell.
///
/// Cancellation is the only fatal error: it stops the caller's whole preflight.
/// A missing interpreter, spawn failure, timeout and unparsable output are
/// returned as an unavailable report so P09 can show the reason while keeping
/// the launch gate closed.
pub fn whpx_partition_self_check(cancel: &CancelToken) -> Result<WhpxPartitionReport, ProbeError> {
    if cancel.is_cancelled() {
        return Err(ProbeError::Cancelled);
    }
    let host = match discover_script_host(SELF_CHECK_TIMEOUT, cancel) {
        Ok(host) => host,
        Err(ScriptFailure::Cancelled) => return Err(ProbeError::Cancelled),
        Err(error) => {
            return Ok(WhpxPartitionReport::unavailable(format!(
                "无法选择受信任的 PowerShell：{error}"
            )));
        }
    };
    let output = match run_script(&host, PARTITION_SCRIPT, &[], SELF_CHECK_TIMEOUT, cancel) {
        Ok(output) => output,
        Err(ScriptFailure::Cancelled) => return Err(ProbeError::Cancelled),
        Err(error) => {
            return Ok(WhpxPartitionReport::unavailable(format!(
                "临时分区自检未执行：{error}"
            )));
        }
    };
    Ok(evaluate_output(&output.stdout))
}

/// Fixed script. No user input is interpolated; the DLL search is pinned to
/// System32; the class exposes only the five reviewed entry points.
pub(crate) const PARTITION_SCRIPT: &str = r#"$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
try {
    $utf8 = New-Object System.Text.UTF8Encoding -ArgumentList $false
    [Console]::OutputEncoding = $utf8
    $OutputEncoding = $utf8
} catch { }
$r = [ordered]@{
    present = $null
    written = $null
    get_capability = $null
    create = $null
    set_property = $null
    setup = $null
    delete = $null
    released = $false
    error = $null
}
$h = [IntPtr]::Zero
try {
    if (-not ('TaoVmWhpxPartition' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class TaoVmWhpxPartition
{
    [DllImport("WinHvPlatform.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern int WHvGetCapability(uint code, out int present, uint size, out uint written);

    [DllImport("WinHvPlatform.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern int WHvCreatePartition(out IntPtr partition);

    [DllImport("WinHvPlatform.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern int WHvSetPartitionProperty(IntPtr partition, uint code, ref uint value, uint size);

    [DllImport("WinHvPlatform.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern int WHvSetupPartition(IntPtr partition);

    [DllImport("WinHvPlatform.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static extern int WHvDeletePartition(IntPtr partition);
}
'@
    }
    $present = [int]0
    $written = [uint32]0
    $r.get_capability = [TaoVmWhpxPartition]::WHvGetCapability([uint32]0, [ref]$present, [uint32]4, [ref]$written)
    $r.present = $present
    $r.written = $written
    if ($r.get_capability -ne 0 -or $written -ne 4 -or $present -eq 0) {
        throw 'hypervisor 不可用或能力查询不完整，未创建分区'
    }
    $r.create = [TaoVmWhpxPartition]::WHvCreatePartition([ref]$h)
    if ($r.create -ne 0 -or $h.ToInt64() -eq 0) {
        $h = [IntPtr]::Zero
        throw 'WHvCreatePartition 未返回有效句柄'
    }
    $value = [uint32]1
    $r.set_property = [TaoVmWhpxPartition]::WHvSetPartitionProperty($h, [uint32]0x1fff, [ref]$value, [uint32]4)
    if ($r.set_property -eq 0) {
        $r.setup = [TaoVmWhpxPartition]::WHvSetupPartition($h)
    }
}
catch { $r.error = $_.Exception.Message }
finally {
    if ($h.ToInt64() -ne 0) {
        try { $r.delete = [TaoVmWhpxPartition]::WHvDeletePartition($h) }
        catch { $r.error = $_.Exception.Message }
        $h = [IntPtr]::Zero
        $r.released = ($r.delete -eq 0)
    }
}
$r | ConvertTo-Json -Compress | Write-Output
"#;

/// Raw script output. Missing/null fields stay `None`; the evaluator treats an
/// incomplete cycle as not passed rather than filling in a default success.
#[derive(Debug, Deserialize)]
struct RawPartitionResult {
    #[serde(default)]
    present: Option<i64>,
    #[serde(default)]
    written: Option<u32>,
    #[serde(default)]
    get_capability: Option<i64>,
    #[serde(default)]
    create: Option<i64>,
    #[serde(default)]
    set_property: Option<i64>,
    #[serde(default)]
    setup: Option<i64>,
    #[serde(default)]
    delete: Option<i64>,
    #[serde(default)]
    released: bool,
    #[serde(default)]
    error: Option<String>,
}

/// Parse the fixed JSON, tolerating BOM/prompt noise like the existing scripts.
fn parse_result(text: &str) -> Option<RawPartitionResult> {
    let text = text.trim_start_matches('\u{feff}');
    let start = text.find('{')?;
    let end = text.rfind('}')?;
    if start > end {
        return None;
    }
    serde_json::from_str(text.get(start..=end)?).ok()
}

/// Evaluate one script output. All five HRESULTs, the four-byte write and the
/// explicit delete must succeed; `set` is checked independently of `setup` so a
/// buggy script cannot pass by calling setup after a failed set.
fn evaluate_output(stdout: &str) -> WhpxPartitionReport {
    let Some(raw) = parse_result(stdout) else {
        return WhpxPartitionReport::unavailable("无法读取临时分区自检输出");
    };
    let detail = format!(
        "get_capability={} written={} present={} create={} set_property={} setup={} delete={} released={}{}",
        opt_i64(raw.get_capability),
        raw.written
            .map_or_else(|| "null".to_owned(), |value| value.to_string()),
        opt_i64(raw.present),
        opt_i64(raw.create),
        opt_i64(raw.set_property),
        opt_i64(raw.setup),
        opt_i64(raw.delete),
        raw.released,
        raw.error.as_deref().map_or_else(String::new, |error| {
            format!(" error={}", short(&error.replace(['\r', '\n'], " "), 200))
        })
    );
    let passed = if raw.get_capability.is_none() && raw.error.is_some() {
        // The script could not even load the fixed class; this is unavailable,
        // not a proven WHPX failure.
        None
    } else {
        Some(
            raw.get_capability == Some(0)
                && raw.written == Some(4)
                && raw.present == Some(1)
                && raw.create == Some(0)
                && raw.set_property == Some(0)
                && raw.setup == Some(0)
                && raw.delete == Some(0)
                && raw.released,
        )
    };
    WhpxPartitionReport {
        passed,
        released: raw.released,
        detail,
    }
}

/// Format a nullable HRESULT; `null` is shown so an incomplete output is visible.
fn opt_i64(value: Option<i64>) -> String {
    value.map_or_else(|| "null".to_owned(), |value| value.to_string())
}

/// Trim diagnostic text without cutting a UTF-8 character.
fn short(text: &str, max_chars: usize) -> String {
    let mut output: String = text.chars().take(max_chars).collect();
    if text.chars().count() > max_chars {
        output.push('…');
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fixed script must pin the System32 DLL, expose no VP/memory/run
    /// entry points, guard setup on a successful set, and delete in `finally`.
    #[test]
    fn script_has_the_reviewed_surface_and_cleanup() {
        assert!(PARTITION_SCRIPT.contains("DefaultDllImportSearchPaths"));
        assert!(PARTITION_SCRIPT.contains("DllImportSearchPath.System32"));
        assert!(PARTITION_SCRIPT.contains("WHvGetCapability"));
        assert!(PARTITION_SCRIPT.contains("WHvCreatePartition"));
        assert!(PARTITION_SCRIPT.contains("WHvSetPartitionProperty"));
        assert!(PARTITION_SCRIPT.contains("WHvSetupPartition"));
        assert!(PARTITION_SCRIPT.contains("WHvDeletePartition"));
        assert!(PARTITION_SCRIPT.contains("if ($r.set_property -eq 0)"));
        assert!(PARTITION_SCRIPT.contains("finally"));
        assert!(PARTITION_SCRIPT.contains("$r.released = ($r.delete -eq 0)"));
        assert!(!PARTITION_SCRIPT.contains("WHvCreateVirtualProcessor"));
        assert!(!PARTITION_SCRIPT.contains("WHvMapGpaRange"));
        assert!(!PARTITION_SCRIPT.contains("WHvRunVirtualProcessor"));
        assert!(!PARTITION_SCRIPT.contains("Invoke-Expression"));
    }

    /// A complete, successful cycle is the only passing shape; `written` must be
    /// the four bytes requested, present must be 1, and delete must be zero.
    #[test]
    fn complete_success_requires_written_and_release() {
        let report = evaluate_output(
            r#"{"present":1,"written":4,"get_capability":0,"create":0,"set_property":0,"setup":0,"delete":0,"released":true}"#,
        );
        assert_eq!(report.passed, Some(true));
        assert!(report.released);

        for bad in [
            r#"{"present":1,"written":2,"get_capability":0,"create":0,"set_property":0,"setup":0,"delete":0,"released":true}"#,
            r#"{"present":0,"written":4,"get_capability":0,"create":0,"set_property":0,"setup":0,"delete":0,"released":true}"#,
            r#"{"present":1,"written":4,"get_capability":0,"create":0,"set_property":1,"setup":0,"delete":0,"released":true}"#,
            r#"{"present":1,"written":4,"get_capability":0,"create":0,"set_property":0,"setup":0,"delete":1,"released":false}"#,
            r#"{"present":1,"written":4,"get_capability":0,"create":0,"set_property":0,"setup":0,"delete":0,"released":false}"#,
        ] {
            assert_eq!(evaluate_output(bad).passed, Some(false), "{bad}");
        }
    }

    /// A failed set must not be rescued by a zero setup result; the evaluator
    /// requires set=0 independently.
    #[test]
    fn failed_set_is_never_a_pass_even_if_setup_is_zero() {
        let report = evaluate_output(
            r#"{"present":1,"written":4,"get_capability":0,"create":0,"set_property":5,"setup":0,"delete":0,"released":true}"#,
        );
        assert_eq!(report.passed, Some(false));
        assert!(report.detail.contains("set_property=5"));
    }

    /// A script/class load failure is unavailable, not a proven WHPX failure;
    /// a parse failure is also unavailable. Neither opens the gate.
    #[test]
    fn load_and_parse_failures_are_unavailable() {
        let load = evaluate_output(
            r#"{"present":null,"written":null,"get_capability":null,"create":null,"set_property":null,"setup":null,"delete":null,"released":false,"error":"Add-Type failed"}"#,
        );
        assert_eq!(load.passed, None);
        assert!(!load.released);

        assert_eq!(evaluate_output("").passed, None);
        assert_eq!(evaluate_output("not json").passed, None);
        assert_eq!(
            evaluate_output(r#"{"present":1"#).passed,
            None,
            "truncated output must not pass"
        );
    }

    /// A missing/interrupted field is treated as a failed cycle, not a pass.
    #[test]
    fn incomplete_output_does_not_pass() {
        let report = evaluate_output(
            r#"{"present":1,"written":4,"get_capability":0,"create":0,"set_property":0,"setup":0,"released":true}"#,
        );
        assert_eq!(report.passed, Some(false));
    }
}
