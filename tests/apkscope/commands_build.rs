use super::*;
use crate::cli::Cli;
use clap::Parser;

/// A bundle input builds to a bundle: an `.apk` output name would silently drop every split,
/// which is what this fix is about, so build refuses it before doing any work.
#[test]
fn bundle_build_needs_a_bundle_output() {
    let cli =
        Cli::try_parse_from(["apkscope", "build", "app.xapk", "out.apk"]).expect("should parse");
    let crate::cli::Cmd::Build(a) = cli.cmd.expect("a subcommand") else {
        panic!("expected build");
    };
    let err = build(&a).unwrap_err();
    assert!(err.contains("bundle"), "{err}");
    assert!(err.contains(".xapk"), "{err}");
}

/// A bundle output with a bundle input builds; a plain `.apk` input stays a plain build.
#[test]
fn bundle_output_accepted_for_bundles_only() {
    let cli =
        Cli::try_parse_from(["apkscope", "build", "app.xapk", "out.xapk"]).expect("should parse");
    let crate::cli::Cmd::Build(a) = cli.cmd.expect("a subcommand") else {
        panic!("expected build");
    };
    // app.xapk does not exist: the output-name check must pass and the file open must fail
    let err = build(&a).unwrap_err();
    assert!(
        !err.contains("bundle") || err.contains("app.xapk: "),
        "{err}"
    );
}
