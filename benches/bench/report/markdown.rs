//! `--format markdown` (the default): the PR-shaped table — a column per build, a row
//! per case — one per APK, the `--hash` table when it ran, and the column legend.

use crate::column::{ColKind, Column};
use crate::measure::{CaseBench, Cell};
use crate::util::machine_line;

use super::{Bench, fmt_rss, fmt_time_noise, verdict};

pub(super) fn emit(bench: &Bench) -> Result<(), String> {
    for r in bench.results {
        println!();
        println!(
            "### {}",
            r.apk
                .file_name()
                .map(|s| s.to_string_lossy())
                .unwrap_or_default()
        );
        println!();
        table(&r.cases, bench.columns, cell_text, bench.columns.len() > 1);
        if bench.opts.hash {
            println!();
            println!("#### Output hashes (`--hash`)");
            println!();
            table(&r.cases, bench.columns, hash_cell_text, false);
        }
    }
    println!();
    println!(
        "Columns: {}",
        bench
            .columns
            .iter()
            .map(column_desc)
            .collect::<Vec<_>>()
            .join(" · ")
    );
    println!(
        "Median of {} runs; apkscope runs are cold (`-q --no-cache`); cells are wall time ± noise \
         (half the span of the runs, printed when a cell ran twice or more), peak RSS. \
         The whole-APK row: `apkscope decompile <apk>` for apkscope, `<tool> <apk>` for tools.",
        bench.opts.runs
    );
    if bench.columns.len() > 1 {
        println!(
            "Δ column: each other column judged against `{}` — `within noise` while the \
             medians' gap is at most the two cells' `±` (the runs' spans overlap), else \
             `faster`/`slower`; `noise unknown` when a side ran once.",
            bench.columns[0].name
        );
    }
    // the machine the numbers came from, so pasted tables stay comparable
    println!("Measured on: {}", machine_line());
    if bench.opts.hash {
        println!();
        let n_refs = bench.columns.iter().filter(|c| c.is_apkscope()).count();
        if n_refs == 0 {
            println!(
                "`--hash`: no apkscope columns given; digests are shown but there is nothing to compare."
            );
        } else if n_refs == 1 {
            println!(
                "`--hash`: only one apkscope column ({}); add a second --compare, --pr or --bin to detect output changes between builds.",
                bench
                    .columns
                    .iter()
                    .find(|c| c.is_apkscope())
                    .map(|c| c.name.as_str())
                    .unwrap_or_default()
            );
        } else if bench.diffs.is_empty() {
            println!("`--hash`: outputs identical across all compared refs.");
        } else {
            println!(
                "**`--hash`: {} case(s) produce different output across the compared refs**",
                bench.diffs.len()
            );
            for d in bench.diffs {
                println!();
                println!(
                    "- {} — {}: {}",
                    d.label,
                    d.apk,
                    d.cols
                        .iter()
                        .map(|(c, h)| format!("{c} = {}", &h[..h.len().min(12)]))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
        }
    }
    Ok(())
}

/// The PR-table shape: first cell empty, columns as columns, cases as rows — and, when
/// `judged`, the last column holding every other column's verdict against the first
/// (`--compare`'s first ref is the baseline). The `--hash` table asks for none: a
/// digest is equal or it is not, noise plays no part in it.
fn table(cases: &[CaseBench], columns: &[Column], cell: fn(&Cell) -> String, judged: bool) {
    let mut head: Vec<String> = vec![String::new()];
    head.extend(columns.iter().map(|c| c.name.clone()));
    if judged {
        head.push(format!("Δ vs {}", columns[0].name));
    }
    println!("| {} |", head.join(" | "));
    let dashes: Vec<&str> = std::iter::repeat_n(" --- ", head.len()).collect();
    println!("|{}|", dashes.join("|"));
    for case in cases {
        if case.cells.iter().all(|c| c.absent) {
            continue;
        }
        let mut row = vec![case.def.label.to_string()];
        row.extend(case.cells.iter().map(cell));
        if judged {
            row.push(case_verdict(case, columns));
        }
        println!("| {} |", row.join(" | "));
    }
}

fn cell_text(c: &Cell) -> String {
    if c.absent {
        return "—".to_string();
    }
    if let Some(e) = &c.err {
        return one_line(&format!("FAILED ({e})"));
    }
    match (c.median_s, c.peak_rss) {
        (Some(t), Some(r)) => format!("{}, {}", fmt_time_noise(t, c.noise_s), fmt_rss(r)),
        (Some(t), None) => fmt_time_noise(t, c.noise_s),
        (None, _) => "n/a".to_string(),
    }
}

/// The last column's cell: every non-baseline column's verdict against the first
/// column's, separated by ` · ` and prefixed with the column name once there is more
/// than one thing being judged.
fn case_verdict(case: &CaseBench, columns: &[Column]) -> String {
    let named = columns.len() > 2;
    case.cells
        .iter()
        .enumerate()
        .skip(1)
        .map(|(i, c)| {
            let v = verdict(&case.cells[0], c);
            if named {
                format!("{} {}", columns[i].name, v)
            } else {
                v
            }
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

fn hash_cell_text(c: &Cell) -> String {
    match (&c.hash, c.absent) {
        (Some(h), _) => format!("`{}`", &h[..h.len().min(12)]),
        (None, true) => "—".to_string(),
        (None, _) => "n/a".to_string(),
    }
}

fn column_desc(c: &Column) -> String {
    match &c.kind {
        // `+dirty` next to the sha: a working tree with uncommitted changes is not
        // named by HEAD's sha alone, and the footer is where the table says so
        ColKind::Apkscope { sha, dirty } => format!(
            "{} = apkscope {}{} ({})",
            c.name,
            &sha[..sha.len().min(7)],
            if *dirty { "+dirty" } else { "" },
            c.exe.display()
        ),
        ColKind::Bin { version } => format!(
            "{} = {} (apkscope {}, given with --bin)",
            c.name,
            c.exe.display(),
            version
        ),
        ColKind::Tool => format!("{} = {} (external tool)", c.name, c.exe.display()),
    }
}

/// keep the table intact: no pipes, no line breaks
fn one_line(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c == '|' || c == '\n' || c == '\r' {
                ' '
            } else {
                c
            }
        })
        .collect()
}
