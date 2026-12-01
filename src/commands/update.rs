use crate::Context;
use crate::cli::UpdateArgs;
use crate::error::Result;

pub fn run(context: &Context, args: UpdateArgs) -> Result<u8> {
    if context.output.quiet {
        return Ok(0);
    }
    println!();
    context.output.heading("PURGE  /  UPDATE POLICY");
    println!("current version: {}", env!("CARGO_PKG_VERSION"));
    println!();
    if args.check {
        println!("Remote update checks are not enabled in this build.");
    }
    println!("Automatic remote updates are not enabled in this build.");
    println!("Purge does not download or execute remote code at runtime.");
    println!();
    println!("Distribution channels:");
    println!("  cargo install --path .            (local source build)");
    println!("  Homebrew tap                      (only when published; verify formula name)");
    println!("  GitHub Releases                   (verify SHA-256SUMS and signed artifacts)");
    println!();
    println!(
        "To update, use the package manager that installed Purge, verify SHA-256 checksums, and confirm the code signature with codesign."
    );
    Ok(0)
}
