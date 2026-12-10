//! The output formats: one file per format, dispatched on `cli::Format`.
//!
//! To add a format, add a variant to `Format` (`cli.rs`), a file here with a
//! `pub(super) fn emit(&Bench) -> Result<(), String>`, and a match arm in `emit`
//! below. Everything a format may need travels in [`Bench`], so no format reaches
//! into the pipeline. The value formatters `fmt_time`/`fmt_rss` are shared by the
//! markdown table and the svg charts, so one place keeps the units honest.

mod json;
mod markdown;
mod svg;

use crate::cli::{Format, Opts};
use crate::column::Column;
use crate::digest::HashDiff;
use crate::measure::{ApkBench, Cell};

/// One finished bench, ready to report: what was measured, under which columns, with
/// which options, and which `--hash` differences were found.
pub(crate) struct Bench<'a> {
    pub(crate) results: &'a [ApkBench],
    pub(crate) columns: &'a [Column],
    pub(crate) opts: &'a Opts,
    pub(crate) diffs: &'a [HashDiff],
}

/// Print the bench in the asked-for format.
pub(crate) fn emit(format: Format, bench: &Bench) -> Result<(), String> {
    match format {
        Format::Markdown => markdown::emit(bench),
        Format::Json => json::emit(bench),
        Format::Svg => svg::emit(bench),
    }
}

/// `211 ms`, `12.8 s`, `3 min 12 s` — the unit follows the value: milliseconds under
/// a second — where cold-query differences live — seconds above it, minutes past a
/// minute. The total rounds first, so a split can never print `1 min 60 s`.
pub(crate) fn fmt_time(s: f64) -> String {
    if s >= 60.0 {
        let total = s.round() as u64;
        format!("{} min {} s", total / 60, total % 60)
    } else if s >= 10.0 {
        format!("{s:.1} s")
    } else if s >= 1.0 {
        format!("{s:.2} s")
    } else if s >= 0.1 {
        format!("{:.0} ms", s * 1000.0)
    } else {
        format!("{:.1} ms", s * 1000.0)
    }
}

/// Peak RSS in MB, the unit every table and chart prints it in.
pub(crate) fn fmt_rss(b: u64) -> String {
    format!("{} MB", (b as f64 / 1_048_576.0).round() as u64)
}

/// `4 ms`, `150 ms`, `2.4 s`, `1 min 3 s` — a noise figure for the `±` beside a
/// cell's time: the same unit ladder as [`fmt_time`] on a value that size, so
/// `156 ms ± 4 ms` reads as one measurement.
pub(crate) fn fmt_noise(s: f64) -> String {
    if s >= 60.0 {
        let total = s.round() as u64;
        format!("{} min {} s", total / 60, total % 60)
    } else if s >= 1.0 {
        format!("{s:.1} s")
    } else {
        format!("{:.0} ms", s * 1000.0)
    }
}

/// A cell's time with its noise — `156 ms ± 4 ms`, the `±` half the span of the
/// runs; a single-run cell has no span, and stays `156 ms`.
pub(crate) fn fmt_time_noise(s: f64, noise: Option<f64>) -> String {
    match noise {
        Some(n) => format!("{} ± {}", fmt_time(s), fmt_noise(n)),
        None => fmt_time(s),
    }
}

/// One cell judged against the baseline's: `—` when either side is absent, `n/a` when
/// either failed, otherwise the median gap in percent with its verdict — `within noise`
/// while the gap is at most the two cells' `±` (the runs' spans overlap), `faster` or
/// `slower` when it is more, so that a difference inside the noise (#91) cannot pass
/// for a real one.
pub(crate) fn verdict(base: &Cell, other: &Cell) -> String {
    if base.absent || other.absent {
        return "—".to_string();
    }
    let (Some(a), Some(b)) = (base.median_s, other.median_s) else {
        return "n/a".to_string();
    };
    let gap = b - a;
    let pct = format!("{:+.0}%", gap / a * 100.0);
    match (base.noise_s, other.noise_s) {
        (Some(na), Some(nb)) if gap.abs() <= na + nb => format!("{pct} — within noise"),
        (Some(_), Some(_)) => format!("{pct} — {}", if gap < 0.0 { "faster" } else { "slower" }),
        _ => format!("{pct} — noise unknown"),
    }
}
