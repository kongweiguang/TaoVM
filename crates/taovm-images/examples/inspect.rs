// @author kongweiguang
//!
//! Read-only image evidence run for P07/P20a.
//!
//! The first import performs one streaming SHA-256 of the original file and
//! writes only the separate catalog database. The catalog is then dropped,
//! reopened, and the same path is imported again; the second import must be an
//! unchanged fast-path result with `hash_computed: false`.
//!
//! The container is detected from content, so the same command works for an IPSW
//! and for an Ubuntu ISO. Nothing is extracted or executed.
//!
//! Usage:
//! `cargo run --example inspect -- --image <file.ipsw|file.iso> --catalog-dir <data-root>`

use std::env;
use std::io::Write;
use std::path::PathBuf;
use std::time::Instant;

use taovm_images::{
    ContainerKind, ImageCatalog, ImageInspector, ImageOrigin, ImportOptions, ImportOutcome,
    IpswInspector, IsoInspector, Progress, ProgressPhase, ProgressSink, Sha256Digest,
    detect_container,
};

/// Evidence-run arguments. All paths are supplied explicitly; the example does
/// not read a user profile or a default TaoVM data directory.
struct Args {
    image: PathBuf,
    catalog_dir: PathBuf,
    expected_sha256: Option<Sha256Digest>,
}

/// Keeps only the minimum state needed to de-duplicate console progress.
/// Progress is written to stderr so the JSON evidence on stdout remains
/// machine-readable; the callback performs no I/O beyond short lines.
struct ProgressPrinter {
    last_hashing_bucket: Option<u8>,
    last_phase: Option<ProgressPhase>,
}

impl ProgressPrinter {
    /// Starts with sentinel `None` values so the first phase and the zero-percent
    /// hash event are not swallowed by an accidental default bucket.
    fn new() -> Self {
        Self {
            last_hashing_bucket: None,
            last_phase: None,
        }
    }
}

impl ProgressSink for ProgressPrinter {
    /// Emits phase changes once and hash progress in 5% buckets. The bucketing
    /// is deliberate: a 25 GB hash produces ~100 underlying callbacks, and a
    /// reviewer needs bounded output without losing completion evidence. The
    /// callback must stay cheap because it runs on the hashing worker; it never
    /// performs file I/O or waits on another thread.
    fn on_progress(&mut self, progress: Progress) {
        let is_hash = matches!(
            progress.phase,
            ProgressPhase::Hashing | ProgressPhase::Verifying
        );
        if !is_hash {
            if self.last_phase != Some(progress.phase) {
                self.last_phase = Some(progress.phase);
                eprintln!("phase: {:?}", progress.phase);
            }
            return;
        }

        let percent = progress
            .total
            .filter(|total| *total > 0)
            .map_or(0, |total| {
                ((progress.processed.saturating_mul(100) / total) as u8).min(100)
            });
        let bucket = percent / 5 * 5;
        let final_event = progress.total == Some(progress.processed);
        let total = progress
            .total
            .map_or_else(|| "?".to_string(), |total| total.to_string());
        if self.last_hashing_bucket != Some(bucket) || final_event {
            self.last_hashing_bucket = Some(bucket);
            eprintln!(
                "{:?}: {percent}% ({}/{} bytes)",
                progress.phase, progress.processed, total
            );
            let _ = std::io::stderr().flush();
        }
    }
}

/// Entry point that maps a failed evidence run to a non-zero exit code so CI or
/// a reviewer cannot mistake partial output for success.
fn main() {
    if let Err(error) = run() {
        eprintln!("inspect example failed: {error}");
        std::process::exit(1);
    }
}

/// Runs the read-only inspection, one full hash import, a catalog reopen and a
/// second import that must use the unchanged identity fast path.
fn run() -> Result<(), String> {
    let args = parse_args()?;
    let source_before = std::fs::metadata(&args.image)
        .map_err(|error| format!("cannot stat source image: {error}"))?;
    let source_before_identity = taovm_images::FileIdentity::from_metadata(&source_before);

    // Content decides the reader; the extension is never consulted.
    let inspector: &dyn ImageInspector =
        match detect_container(&args.image).map_err(|error| error.to_string())? {
            ContainerKind::Zip => &IpswInspector,
            ContainerKind::Iso => &IsoInspector,
            ContainerKind::Unknown => {
                return Err("the file is neither a ZIP/IPSW nor an ISO 9660 image".to_string());
            }
        };
    let mut inspect_progress = ProgressPrinter::new();
    let metadata = inspector
        .inspect(
            &args.image,
            &taovm_images::InspectOptions::default(),
            &mut inspect_progress,
        )
        .map_err(|error| error.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "event": "inspection",
            "metadata": metadata,
        }))
        .map_err(|error| error.to_string())?
    );

    let started = Instant::now();
    let mut catalog = ImageCatalog::open(&args.catalog_dir).map_err(|error| error.to_string())?;
    let catalog_path = catalog.path().to_path_buf();
    let first_options = ImportOptions {
        origin: ImageOrigin::LocalFile,
        expected_sha256: args.expected_sha256,
        ..ImportOptions::default()
    };
    let mut first_progress = ProgressPrinter::new();
    let first = catalog
        .import_image(inspector, &args.image, &first_options, &mut first_progress)
        .map_err(|error| error.to_string())?;
    let first_elapsed = started.elapsed();
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "event": "first_import",
            "outcome": outcome_summary(&first),
            "elapsed_seconds": first_elapsed.as_secs_f64(),
        }))
        .map_err(|error| error.to_string())?
    );
    drop(catalog);

    // Reopen deliberately: this proves the reference and content rows are
    // durable, not just in-memory state on the first connection.
    let mut reopened = ImageCatalog::open(&args.catalog_dir).map_err(|error| error.to_string())?;
    let second_options = ImportOptions {
        origin: ImageOrigin::LocalFile,
        ..ImportOptions::default()
    };
    let mut second_progress = ProgressPrinter::new();
    let second = reopened
        .import_image(
            inspector,
            &args.image,
            &second_options,
            &mut second_progress,
        )
        .map_err(|error| error.to_string())?;
    let second_elapsed = started.elapsed();
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "event": "second_import_after_reopen",
            "outcome": outcome_summary(&second),
            "elapsed_seconds_since_start": second_elapsed.as_secs_f64(),
        }))
        .map_err(|error| error.to_string())?
    );

    let references = reopened
        .list_references()
        .map_err(|error| error.to_string())?;
    let contents = reopened
        .list_contents()
        .map_err(|error| error.to_string())?;
    let source_after = std::fs::metadata(&args.image)
        .map_err(|error| format!("cannot re-stat source image: {error}"))?;
    let source_after_identity = taovm_images::FileIdentity::from_metadata(&source_after);
    let source_unchanged = source_before_identity.matches(&source_after_identity);
    let second_was_unchanged = matches!(second, ImportOutcome::Unchanged { .. });
    let first_hashed = first.hash_computed();
    let second_hashed = second.hash_computed();
    let evidence = serde_json::json!({
        "event": "evidence",
        "source_path": args.image.to_string_lossy(),
        "catalog_path": catalog_path.to_string_lossy(),
        "source_size_bytes": source_before_identity.size_bytes,
        "source_unchanged": source_unchanged,
        "first_import_hashed": first_hashed,
        "second_import_hashed": second_hashed,
        "second_import_was_unchanged": second_was_unchanged,
        "content_count": contents.len(),
        "reference_count": references.len(),
        "reference": references.first(),
        "content": contents.first(),
        "elapsed_seconds": second_elapsed.as_secs_f64(),
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&evidence).map_err(|error| error.to_string())?
    );

    if !source_unchanged {
        return Err("source image changed during the evidence run".to_string());
    }
    if !first_hashed {
        return Err(
            "first import did not compute a hash; use a fresh catalog directory".to_string(),
        );
    }
    if second_hashed || !second_was_unchanged {
        return Err("second import unexpectedly hashed or changed the reference".to_string());
    }
    if contents.len() != 1 || references.len() != 1 {
        return Err("expected exactly one content and one reference after reopening".to_string());
    }
    Ok(())
}

/// Reduces an outcome to the fields needed for evidence, avoiding a second copy
/// of the full model list in stdout.
fn outcome_summary(outcome: &ImportOutcome) -> serde_json::Value {
    let reference = outcome.reference();
    match outcome {
        ImportOutcome::Imported {
            deduplicated,
            hash_computed,
            replaced,
            ..
        } => serde_json::json!({
            "kind": "imported",
            "hash_computed": hash_computed,
            "deduplicated": deduplicated,
            "replaced": replaced,
            "ref_id": reference.ref_id,
            "content_id": reference.content_id,
            "sha256": reference.sha256,
            "size_bytes": reference.size_bytes,
            "origin": reference.origin,
            "trust": reference.trust,
            "verified_at": reference.verified_at,
            "last_seen_at": reference.last_seen_at,
            "display_name": reference.display_name,
        }),
        ImportOutcome::Unchanged {
            hash_computed,
            metadata_refreshed,
            ..
        } => serde_json::json!({
            "kind": "unchanged",
            "hash_computed": hash_computed,
            "metadata_refreshed": metadata_refreshed,
            "ref_id": reference.ref_id,
            "content_id": reference.content_id,
            "sha256": reference.sha256,
            "size_bytes": reference.size_bytes,
            "origin": reference.origin,
            "trust": reference.trust,
            "verified_at": reference.verified_at,
            "last_seen_at": reference.last_seen_at,
            "display_name": reference.display_name,
        }),
    }
}

/// Parses a deliberately tiny argument surface; the product CLI will own a
/// richer parser later, while this example stays dependency-light.
fn parse_args() -> Result<Args, String> {
    let mut image = None;
    let mut catalog_dir = None;
    let mut expected_sha256 = None;
    let mut args = env::args().skip(1);
    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--image" | "--ipsw" | "--iso" => {
                image = Some(PathBuf::from(args.next().ok_or("--image needs a path")?));
            }
            "--catalog-dir" => {
                catalog_dir = Some(PathBuf::from(
                    args.next().ok_or("--catalog-dir needs a path")?,
                ));
            }
            "--expected-sha256" => {
                let value = args
                    .next()
                    .ok_or("--expected-sha256 needs 64 hex characters")?;
                expected_sha256 =
                    Some(Sha256Digest::from_hex(&value).map_err(|error| error.to_string())?);
            }
            "--help" | "-h" => {
                return Err(
                    "usage: inspect --image <file.ipsw|file.iso> --catalog-dir <data-root> [--expected-sha256 <hex>]"
                        .to_string(),
                );
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(Args {
        image: image.ok_or("missing --image")?,
        catalog_dir: catalog_dir.ok_or("missing --catalog-dir")?,
        expected_sha256,
    })
}
