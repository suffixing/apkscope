//! The run loops: every case against every column, `--runs` times, the rounds
//! interleaved — round 1 of every column, then round 2 — and folded into [`Cell`]
//! medians with their noise, the runs' spread scaled to a standard error of the
//! median. This is the only place that decides what a cell records; cases and columns
//! arrive as data, so the loop never changes when either grows.

use std::{
    fs,
    path::{Path, PathBuf},
};

use crate::case::{self, CaseDef, CaseInput};
use crate::cli::Opts;
use crate::column::Column;
use crate::digest::{apk_digest, digest_hex};
use crate::exec::run_once;
use crate::util::slug;

pub(crate) struct Cell {
    /// median wall time over the successful runs
    pub(crate) median_s: Option<f64>,
    /// the successful runs' spread scaled to a standard error of their median — the
    /// cell's noise, printed as the `±` beside the median. `None` when fewer than
    /// two runs succeeded: one run says nothing about spread
    pub(crate) noise_s: Option<f64>,
    /// median peak RSS over the successful runs, in bytes
    pub(crate) peak_rss: Option<u64>,
    /// SHA-256 of the first successful run's output (with `--hash`)
    pub(crate) hash: Option<String>,
    /// set when every run failed: what to print in the cell
    pub(crate) err: Option<String>,
    /// the case does not apply to this column (`--tool` on an apkscope-only case)
    pub(crate) absent: bool,
}

pub(crate) struct CaseBench {
    pub(crate) def: &'static CaseDef,
    pub(crate) cells: Vec<Cell>,
}

pub(crate) struct ApkBench {
    pub(crate) apk: PathBuf,
    /// the class the `decompile`/`smali` cases use, picked from `classes` output
    pub(crate) class: Option<String>,
    pub(crate) cases: Vec<CaseBench>,
}

pub(crate) fn measure(
    opts: &Opts,
    repo: &Path,
    columns: &[Column],
    apks: &[PathBuf],
) -> Result<Vec<ApkBench>, String> {
    let cases: Vec<&'static CaseDef> = if opts.only_cases.is_empty() {
        case::default_cases().collect()
    } else {
        let mut v = Vec::new();
        for name in &opts.only_cases {
            v.push(case::case_def(name).ok_or_else(|| {
                format!(
                    "unknown case {name}; valid: {}",
                    case::all_cases()
                        .iter()
                        .map(|c| c.id)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            })?);
        }
        v
    };
    if opts.runs == 0 {
        return Err("--runs must be at least 1".into());
    }
    let mut results = Vec::new();
    for apk in apks {
        // the class every column decompiles, picked once, so the outputs (and their
        // --hash digests) are comparable across columns. `--class` names it outright;
        // otherwise the first apkscope column that manages a `classes` run picks it —
        // a column that cannot run `classes` must not blank the one-class rows for
        // every other column too, so the pick falls through to the next column
        let class = if let Some(class) = &opts.class {
            Some(class.clone())
        } else if cases.iter().any(|c| c.needs_class) {
            let picked = pick_class(columns, apk);
            if picked.is_none() {
                eprintln!(
                    "{}: no class found; the decompile/smali cases will read n/a",
                    apk.display()
                );
            }
            picked
        } else {
            None
        };
        if let Some(c) = &class {
            eprintln!("{}: one-class rows run against {c}", apk.display());
        }
        eprintln!(
            "{}: {} cases × {} columns × {} runs",
            apk.display(),
            cases.len(),
            columns.len(),
            opts.runs
        );
        let mut case_benches = Vec::new();
        for def in &cases {
            // the rounds are interleaved — round 1 of every column, then round 2 — so
            // thermal or background drift during a case spreads over both sides of
            // the comparison instead of landing on the column that ran its rounds last
            let mut plans: Vec<Plan> = columns
                .iter()
                .map(|col| plan_cell(repo, def, col, apk, class.as_deref()))
                .collect();
            for _ in 0..opts.runs {
                for plan in &mut plans {
                    if let Plan::Runs(runs) = plan {
                        runs.run_round(opts, def);
                    }
                }
            }
            let cells = plans
                .into_iter()
                .map(|plan| match plan {
                    Plan::Runs(runs) => runs.finish(opts, def, apk),
                    Plan::Done(cell) => cell,
                })
                .collect();
            case_benches.push(CaseBench { def, cells });
        }
        results.push(ApkBench {
            apk: apk.clone(),
            class,
            cases: case_benches,
        });
    }
    Ok(results)
}

/// A column's cell, either pending its runs or already decided: the `--tool` rows
/// (`absent`) and the no-class rows never spawn a process.
enum Plan<'a> {
    Runs(CellRuns<'a>),
    Done(Cell),
}

/// One cell's pending runs: what to spawn and what the runs said so far, kept per
/// column so the rounds can interleave.
struct CellRuns<'a> {
    /// the column, for its binary and its name in the warnings
    col: &'a Column,
    args: Vec<String>,
    cwd: Option<PathBuf>,
    /// the rebuilt APK, whose entry list the `build` case hashes
    out_apk: PathBuf,
    times: Vec<f64>,
    rss: Vec<u64>,
    hash: Option<String>,
    fail: Option<String>,
    failed_runs: usize,
}

fn plan_cell<'a>(
    repo: &Path,
    def: &CaseDef,
    col: &'a Column,
    apk: &Path,
    class: Option<&str>,
) -> Plan<'a> {
    if !col.is_apkscope() && def.apkscope_only {
        return Plan::Done(Cell {
            median_s: None,
            noise_s: None,
            peak_rss: None,
            hash: None,
            err: None,
            absent: true,
        });
    }
    if def.needs_class && class.is_none() {
        return Plan::Done(Cell {
            median_s: None,
            noise_s: None,
            peak_rss: None,
            hash: None,
            err: None,
            absent: false,
        });
    }
    // every column gets its own scratch dir: tools may drop files next to their output
    // (`jadx app.apk` writes an `app/` folder), and `build` writes out.apk per column
    let apk_slug = slug(
        &apk.file_name()
            .map(|s| s.to_string_lossy())
            .unwrap_or_default(),
    );
    let out_dir = repo
        .join("target/bench/out")
        .join(apk_slug)
        .join(slug(&col.name));
    let out_apk = out_dir.join("out.apk");
    let _ = fs::create_dir_all(&out_dir);
    let input = CaseInput {
        apk,
        class,
        out: Some(&out_apk),
    };
    let (args, cwd) = if col.is_apkscope() {
        (def.argv(&input), None)
    } else {
        (vec![apk.display().to_string()], Some(out_dir))
    };
    Plan::Runs(CellRuns {
        col,
        args,
        cwd,
        out_apk,
        times: Vec::new(),
        rss: Vec::new(),
        hash: None,
        fail: None,
        failed_runs: 0,
    })
}

impl CellRuns<'_> {
    /// One round: one run of this cell's column.
    fn run_round(&mut self, opts: &Opts, def: &CaseDef) {
        match run_once(&self.col.exe, &self.args, self.cwd.as_deref()) {
            Ok(ro) if ro.exit == 0 => {
                self.times.push(ro.seconds);
                if let Some(b) = ro.peak_rss {
                    self.rss.push(b);
                }
                if opts.hash && self.hash.is_none() {
                    // a failed digest disables the comparison for this cell (hash stays
                    // None) instead of failing the run that produced the output
                    let digest = if def.id == "build" {
                        apk_digest(&self.out_apk)
                    } else {
                        Ok(digest_hex(&ro.stdout))
                    };
                    self.hash = match digest {
                        Ok(h) => Some(h),
                        Err(e) => {
                            eprintln!("warning: {} on {}: {e}", def.label, self.col.name);
                            None
                        }
                    };
                }
            }
            Ok(ro) => {
                self.failed_runs += 1;
                self.fail = Some(fail_msg(ro.exit, &ro.stderr));
            }
            Err(e) => {
                self.failed_runs += 1;
                self.fail = Some(e);
            }
        }
    }

    /// The cell after all its rounds: medians, noise, and the warnings a partial or
    /// total failure prints, never silently.
    fn finish(self, opts: &Opts, def: &CaseDef, apk: &Path) -> Cell {
        if self.failed_runs > 0 {
            eprintln!(
                "warning: {}/{} runs failed for {} — {} on {}: {}",
                self.failed_runs,
                opts.runs,
                self.col.name,
                def.label,
                apk.display(),
                self.fail.as_deref().unwrap_or("?")
            );
        }
        if self.times.is_empty() {
            return Cell {
                median_s: None,
                noise_s: None,
                peak_rss: None,
                hash: self.hash,
                err: self.fail,
                absent: false,
            };
        }
        let mut times = self.times;
        let mut rss = self.rss;
        Cell {
            median_s: median_f64(&mut times),
            noise_s: noise(&times),
            peak_rss: median_u64(&mut rss),
            hash: self.hash,
            err: None,
            absent: false,
        }
    }
}

/// The class the one-class rows decompile: the first line of `classes` output,
/// from the first apkscope column that yields one — a build whose `classes` fails
/// gives the next column its turn instead of blanking the rows for all of them.
fn pick_class(columns: &[Column], apk: &Path) -> Option<String> {
    let classes = case::case_def("classes").expect("the classes case exists");
    for col in columns.iter().filter(|c| c.is_apkscope()) {
        let input = CaseInput {
            apk,
            class: None,
            out: None,
        };
        let Some(out) = run_once(&col.exe, &classes.argv(&input), None).ok() else {
            eprintln!(
                "warning: `classes` did not run on {}; trying the next column",
                col.name
            );
            continue;
        };
        if out.exit != 0 {
            eprintln!(
                "warning: `classes` failed on {}; trying the next column",
                col.name
            );
            continue;
        }
        if let Some(line) = String::from_utf8_lossy(&out.stdout).lines().next() {
            let line = line.trim();
            if !line.is_empty() {
                return Some(line.to_string());
            }
        }
        eprintln!(
            "warning: `classes` printed no class on {}; trying the next column",
            col.name
        );
    }
    None
}

fn fail_msg(exit: i32, stderr: &str) -> String {
    let first = stderr
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or_default()
        .trim();
    let mut m = format!("exit {exit}");
    if !first.is_empty() {
        m.push_str(": ");
        m.push_str(&first.chars().take(60).collect::<String>());
    }
    m
}

fn median_f64(v: &mut [f64]) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    v.sort_by(|a, b| a.total_cmp(b));
    Some(v[v.len() / 2])
}

/// The runs' spread scaled to a standard error of their median: the median absolute
/// deviation (its 1.4826 multiple is the sigma-equivalent) times 1.25 / sqrt(n), the
/// median's own finite-sample error. Unlike half the span it does not grow with the
/// run count, and one outlier cannot set it alone; a gap between two medians is only
/// a change once it clears about twice their errors added (#91).
pub(crate) fn noise(v: &[f64]) -> Option<f64> {
    if v.len() < 2 {
        return None;
    }
    let mut sorted = v.to_vec();
    let med = median_f64(&mut sorted)?;
    let mut devs: Vec<f64> = v.iter().map(|x| (x - med).abs()).collect();
    let mad = median_f64(&mut devs)?;
    Some(1.4826 * mad * 1.25 / (v.len() as f64).sqrt())
}

fn median_u64(v: &mut [u64]) -> Option<u64> {
    if v.is_empty() {
        return None;
    }
    v.sort_unstable();
    Some(v[v.len() / 2])
}
