// @author kongweiguang

//! Real image-import acceptance entry for the product assembly.
//!
//! This example goes through the same `Manager`/`WorkbenchBackend` path the native
//! workbench uses: it opens the data root, runs the real catalog adapter, imports
//! one local image (one streaming SHA-256), prints the stored metadata/binding
//! and, optionally, creates a real machine bound to that reference. The format is
//! detected from content, so the same command works for an IPSW or an Ubuntu ISO;
//! the created machine uses the binding's family and architecture.
//!
//! It never writes to the image and never uses the default user data root; both
//! paths are explicit. Use a temporary data directory for acceptance:
//!
//! ```powershell
//! cargo run -p taovm-manager --example import_image -- `
//!   --image '<UniversalMac...Restore.ipsw_or_ubuntu.iso>' `
//!   --data-dir '<isolated-temp-data-root>' `
//!   --machine-name '镜像验收机'
//! ```

use std::{
    env,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::Instant,
};

use taovm_application::{
    ImageImportObserver, ImageImportPhase, ImageImportProgress, ImageImportRequest,
};
use taovm_domain::{GuestArch, GuestFamily, GuestProfile, MachineName, MachineSpec};
use taovm_manager::Manager;

/// Minimal argument surface; every path is required or optional explicitly, and
/// the example never falls back to the user's real data directory.
struct Args {
    image: PathBuf,
    data_dir: PathBuf,
    expected_sha256: Option<String>,
    machine_name: Option<String>,
}

/// Progress printer for a long hash. It writes only phase changes and whole
/// percentages to stderr, so stdout stays machine-readable JSON evidence.
struct ProgressPrinter {
    last_percent: AtomicU8,
    last_phase: AtomicU8,
}

impl ProgressPrinter {
    /// Start with sentinel values so the first phase and 0% are shown.
    fn new() -> Self {
        Self {
            last_percent: AtomicU8::new(u8::MAX),
            last_phase: AtomicU8::new(u8::MAX),
        }
    }
}

impl ImageImportObserver for ProgressPrinter {
    /// Runs on the import worker. It only formats two bounded lines and does not
    /// touch a window or a file.
    fn observe(&self, progress: ImageImportProgress) {
        let phase = match progress.phase {
            ImageImportPhase::Inspecting => 0,
            ImageImportPhase::Hashing => 1,
            ImageImportPhase::Committing => 2,
            ImageImportPhase::Verifying => 3,
            ImageImportPhase::Copying => 4,
            ImageImportPhase::CopyVerifying => 5,
            ImageImportPhase::CopyPublishing => 6,
        };
        if self.last_phase.swap(phase, Ordering::Relaxed) != phase {
            eprintln!("phase: {}", progress.phase.label());
        }
        if let Some(percent) = progress.percent() {
            let bucket = percent / 5 * 5;
            if self.last_percent.swap(bucket, Ordering::Relaxed) != bucket {
                eprintln!("{}: {bucket}%", progress.phase.label());
            }
        }
    }
}

/// Entry point; a failure exits non-zero so a reviewer cannot mistake partial
/// output for a successful import.
fn main() {
    if let Err(error) = run() {
        eprintln!("import_image example failed: {error}");
        std::process::exit(1);
    }
}

/// Parse arguments, import once, print evidence and optionally create a machine.
fn run() -> Result<(), String> {
    let args = parse_args()?;
    let source_before =
        std::fs::metadata(&args.image).map_err(|error| format!("cannot stat image: {error}"))?;
    let manager = Manager::open(args.data_dir.clone())
        .map_err(|error| format!("cannot open data root: {error}"))?;
    let backend = manager.backend();
    let started = Instant::now();
    let result = backend
        .import_image(
            ImageImportRequest {
                path: args.image.to_string_lossy().into_owned(),
                expected_sha256: args.expected_sha256,
                replace_changed: false,
                managed_copy: false,
            },
            &taovm_application::CancelToken::new(),
            Arc::new(ProgressPrinter::new()) as Arc<dyn ImageImportObserver>,
        )
        .map_err(|error| format!("import failed: {error}"))?;
    let elapsed = started.elapsed();
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "event": "import",
            "elapsed_seconds": elapsed.as_secs_f64(),
            "hash_computed": result.hash_computed,
            "deduplicated": result.deduplicated,
            "replaced": result.replaced,
            "record": result.record,
        }))
        .map_err(|error| error.to_string())?
    );

    let library = backend
        .image_library()
        .map_err(|error| format!("cannot list library: {error}"))?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "event": "library",
            "count": library.images.len(),
            "issues": library.issues,
            "usage": backend.image_usage().map_err(|error| error.to_string())?,
        }))
        .map_err(|error| error.to_string())?
    );

    if let Some(name) = args.machine_name {
        let binding = result
            .record
            .binding
            .clone()
            .ok_or_else(|| "imported record has no bindable family".to_owned())?;
        let arch = match binding.architectures.first() {
            Some(taovm_domain::ImageArch::Arm64) => GuestArch::Aarch64,
            _ => GuestArch::X86_64,
        };
        let mut spec = MachineSpec::new(
            MachineName::parse(&name).map_err(|error| error.message().to_owned())?,
            GuestProfile::new(binding.family, arch),
        )
        .with_image(binding.clone());
        // macOS ARM needs the product memory floor; Linux keeps the wizard's
        // lighter default. Neither value starts a guest or writes a disk.
        spec = if binding.family == GuestFamily::Macos {
            spec.with_memory_mib(16_384).with_disk_gib(100)
        } else {
            spec.with_disk_gib(64)
        };
        let machine = backend
            .create_machine(spec)
            .map_err(|error| format!("create machine failed: {error}"))?;
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "event": "machine_created",
                "machine_id": machine.id(),
                "revision": machine.revision(),
                "image": machine.spec().image,
            }))
            .map_err(|error| error.to_string())?
        );
    }

    let source_after =
        std::fs::metadata(&args.image).map_err(|error| format!("cannot re-stat image: {error}"))?;
    let unchanged = source_before.len() == source_after.len()
        && source_before.modified().ok() == source_after.modified().ok();
    if !unchanged {
        return Err("source IPSW changed during the run".to_owned());
    }
    Ok(())
}

/// Parse the reviewed flag set; no positional arguments and no implicit defaults
/// for the two paths.
fn parse_args() -> Result<Args, String> {
    let mut image = None;
    let mut data_dir = None;
    let mut expected_sha256 = None;
    let mut machine_name = None;
    let mut args = env::args().skip(1);
    let usage = "usage: import_image --image <file.ipsw|file.iso> --data-dir <isolated-data-root> \
                 [--expected-sha256 <hex>] [--machine-name <name>]";
    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--image" | "--ipsw" | "--iso" => {
                image = Some(PathBuf::from(args.next().ok_or("--image needs a path")?))
            }
            "--data-dir" => {
                data_dir = Some(PathBuf::from(args.next().ok_or("--data-dir needs a path")?))
            }
            "--expected-sha256" => {
                expected_sha256 = Some(
                    args.next()
                        .ok_or("--expected-sha256 needs 64 hex characters")?,
                )
            }
            "--machine-name" => {
                machine_name = Some(args.next().ok_or("--machine-name needs a value")?)
            }
            "--help" | "-h" => return Err(usage.to_owned()),
            other => return Err(format!("unknown argument: {other}; {usage}")),
        }
    }
    Ok(Args {
        image: image.ok_or("missing --image")?,
        data_dir: data_dir.ok_or("missing --data-dir")?,
        expected_sha256,
        machine_name,
    })
}
