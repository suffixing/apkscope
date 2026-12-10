//! `--selftest`: the harness's own arithmetic asserted — the noise halves, the `±`
//! formatting, the verdict wording. The bench target is a `harness = false` binary
//! that CI compiles but never runs, so its math has no `cargo test` to live in; this
//! flag is that test, run as `cargo bench --no-default-features -- --selftest`.

use crate::measure::{Cell, half_range};
use crate::report::{fmt_noise, fmt_time_noise, verdict};

/// A measured cell: the given median and noise, nothing failed, nothing absent.
fn measured(median_s: f64, noise_s: Option<f64>) -> Cell {
    Cell {
        median_s: Some(median_s),
        noise_s,
        peak_rss: None,
        hash: None,
        err: None,
        absent: false,
    }
}

/// A cell that never ran: the `--tool` rows (`absent`) and the failed ones (`err`).
fn empty(err: Option<String>, absent: bool) -> Cell {
    Cell {
        median_s: None,
        noise_s: None,
        peak_rss: None,
        hash: None,
        err,
        absent,
    }
}

pub(crate) fn selftest() -> std::process::ExitCode {
    // the noise of a cell: half the span of its runs, order-free, and nothing below
    // two runs — one run says nothing about spread
    assert_eq!(half_range(&[]), None);
    assert_eq!(half_range(&[1.0]), None);
    assert_eq!(half_range(&[1.0, 3.0]), Some(1.0));
    assert_eq!(half_range(&[2.0, 1.0, 3.0]), Some(1.0));
    // the `±` figure keeps fmt_time's unit ladder
    assert_eq!(fmt_noise(0.004), "4 ms");
    assert_eq!(fmt_noise(0.15), "150 ms");
    assert_eq!(fmt_noise(2.0), "2.0 s");
    assert_eq!(fmt_noise(63.4), "1 min 3 s");
    assert_eq!(fmt_time_noise(0.156, Some(0.004)), "156 ms ± 4 ms");
    assert_eq!(fmt_time_noise(0.156, None), "156 ms");
    assert_eq!(fmt_time_noise(5.29, Some(0.15)), "5.29 s ± 150 ms");
    assert_eq!(fmt_time_noise(192.0, Some(3.2)), "3 min 12 s ± 3.2 s");
    // the verdicts: within noise / faster / slower / unknown / absent / failed
    // #91's shape: 156 vs 154 ms with ± 4 and ± 5 — a difference, but only noise
    assert_eq!(
        verdict(&measured(0.156, Some(0.004)), &measured(0.154, Some(0.005))),
        "-1% — within noise"
    );
    assert_eq!(
        verdict(&measured(0.195, Some(0.006)), &measured(0.173, Some(0.005))),
        "-11% — faster"
    );
    assert_eq!(
        verdict(&measured(0.156, Some(0.004)), &measured(0.170, Some(0.003))),
        "+9% — slower"
    );
    // the boundary itself: a gap exactly the two `±` added still counts as noise
    assert_eq!(
        verdict(&measured(1.0, Some(0.5)), &measured(2.0, Some(0.5))),
        "+100% — within noise"
    );
    // one run on a side: a gap, but no noise to judge it against
    assert_eq!(
        verdict(&measured(0.156, None), &measured(0.154, Some(0.005))),
        "-1% — noise unknown"
    );
    // cells that cannot be compared at all
    assert_eq!(
        verdict(&measured(0.156, Some(0.004)), &empty(None, true)),
        "—"
    );
    assert_eq!(
        verdict(
            &empty(Some("exit 1".into()), false),
            &measured(0.156, Some(0.004))
        ),
        "n/a"
    );
    println!("selftest: noise halves, `±` formatting and verdicts all asserted");
    std::process::ExitCode::SUCCESS
}
