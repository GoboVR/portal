//! Phase 0 skeleton: report the version.

use std::io::{self, Write};

fn main() -> io::Result<()> {
    let mut out = io::stdout().lock();
    match writeln!(
        out,
        "portal-server {} (Phase 0 skeleton)",
        env!("CARGO_PKG_VERSION")
    ) {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        other => other,
    }
}
