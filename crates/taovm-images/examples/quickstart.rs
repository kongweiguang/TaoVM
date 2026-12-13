// @author kongweiguang
//!
//! Minimal public-API example for the merge stage.
//!
//! Unlike `inspect`, this example does not run the long evidence flow: it only
//! demonstrates inspection and one import through the public contracts. Point
//! it at a small fixture during development; a real IPSW import is intentionally
//! a full streaming hash and should be run once.
//!
//! `cargo run --example quickstart -- <image.ipsw> <data-root>`

use std::ffi::OsString;
use std::io;
use std::path::Path;

use taovm_images::{ImageCatalog, ImageInspector, ImportOptions, IpswInspector};

/// Minimal entry point: two explicit paths in, inspection plus one public
/// catalog import out. Errors are returned so the process exits non-zero.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let ipsw = next_arg(&mut args, "image.ipsw")?;
    let data_root = next_arg(&mut args, "data-root")?;

    let inspector = IpswInspector;
    let metadata = inspector.inspect(
        Path::new(&ipsw),
        &taovm_images::InspectOptions::default(),
        &mut (),
    )?;
    println!("{}", serde_json::to_string_pretty(&metadata)?);

    let mut catalog = ImageCatalog::open(Path::new(&data_root))?;
    let outcome = catalog.import_ipsw(
        &inspector,
        Path::new(&ipsw),
        &ImportOptions::default(),
        &mut (),
    )?;
    println!("{}", serde_json::to_string_pretty(outcome.reference())?);
    Ok(())
}

/// Reads one required positional argument while keeping the example dependency
/// free and the failure message actionable.
fn next_arg(args: &mut impl Iterator<Item = OsString>, name: &str) -> Result<OsString, io::Error> {
    args.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("missing {name}; usage: quickstart <image.ipsw> <data-root>"),
        )
    })
}
