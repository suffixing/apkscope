//! The machine the numbers came from: CPU model, physical cores, hardware threads, RAM
//! and OS. The Markdown footer prints it as one line, the JSON report as an object and the
//! SVG charts as a subtitle, so a table pasted into a PR or `BENCHMARKS.md` says what it
//! was measured on and stays comparable with the others there.
//!
//! Everything is read from what the OS already exposes — `/proc` on Linux, `sysctl` on
//! macOS, PowerShell's CIM classes on Windows — with nothing external installed. Best
//! effort, like the rest of the harness: whatever cannot be read drops out of the line
//! instead of failing the bench.

use std::{fs, process::Command};

use serde_json::{Value, json};

/// What one bench ran on. Only [`os`](Self::os) is always known: a container may hide the
/// CPU model, a VM its RAM, and a table that says less is still true.
pub(crate) struct Hardware {
    /// the CPU's marketing name, as `/proc/cpuinfo` or the registry spells it
    pub(crate) cpu: Option<String>,
    /// physical cores across every socket
    pub(crate) cores: Option<u32>,
    /// hardware threads (logical processors) across every socket
    pub(crate) threads: Option<u32>,
    /// total physical memory, in bytes
    pub(crate) ram: Option<u64>,
    /// the OS with its marketing name: `Ubuntu 24.04 LTS`, `macOS 15.1`,
    /// `Windows 11 (build 22631)`
    pub(crate) os: String,
}

impl Hardware {
    /// Read the machine this process runs on.
    pub(crate) fn detect() -> Hardware {
        let (cores, threads, ram) = resources();
        Hardware {
            cpu: cpu_model(),
            cores,
            threads,
            ram,
            os: os_pretty(),
        }
    }

    /// One line for a report footer: `i7-10850H · 6 cores / 12 threads · 32 GB · Windows 11`.
    pub(crate) fn line(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(cpu) = &self.cpu {
            parts.push(cpu.clone());
        }
        parts.extend(core_line(self.cores, self.threads));
        if let Some(ram) = self.ram {
            // binary gigabytes, which is what every OS means when it says "32 GB"
            parts.push(format!(
                "{} GB",
                (ram as f64 / 1_073_741_824.0).round() as u64
            ));
        }
        parts.push(self.os.clone());
        parts.join(" · ")
    }

    /// The same as a JSON object, for `--format json`.
    pub(crate) fn json(&self) -> Value {
        json!({
            "cpu": self.cpu,
            "cores": self.cores,
            "threads": self.threads,
            "ram_bytes": self.ram,
            "os": self.os,
        })
    }
}

/// `6 cores / 12 threads`, or whichever of the two is known.
fn core_line(cores: Option<u32>, threads: Option<u32>) -> Option<String> {
    match (cores, threads) {
        (Some(c), Some(t)) if c == t => Some(format!("{c} cores")),
        (Some(c), Some(t)) => Some(format!("{c} cores / {t} threads")),
        (Some(c), None) => Some(format!("{c} cores")),
        (None, Some(t)) => Some(format!("{t} threads")),
        (None, None) => None,
    }
}

/// Cores, threads and RAM from one probe per platform — one process spawned, not one per
/// value, which matters on Windows where each PowerShell start costs a few hundred
/// milliseconds.
fn resources() -> (Option<u32>, Option<u32>, Option<u64>) {
    if cfg!(target_os = "linux") {
        linux_resources()
    } else if cfg!(target_os = "macos") {
        macos_resources()
    } else if cfg!(target_os = "windows") {
        windows_resources()
    } else {
        (None, None, None)
    }
}

fn linux_resources() -> (Option<u32>, Option<u32>, Option<u64>) {
    let info = fs::read_to_string("/proc/cpuinfo").ok();
    let threads = info
        .as_deref()
        .map(|s| s.lines().filter(|l| l.starts_with("processor")).count() as u32);
    let cores = info.as_deref().and_then(|s| {
        // `cpu cores` counts one socket's cores and `physical id` says how many sockets
        // there are: their product is the machine's cores, not its hyperthreads
        let per_socket = s
            .lines()
            .find(|l| l.starts_with("cpu cores"))
            .and_then(|l| l.split(':').nth(1))
            .and_then(|v| v.trim().parse::<u32>().ok())?;
        let mut sockets: Vec<&str> = s
            .lines()
            .filter(|l| l.starts_with("physical id"))
            .map(str::trim)
            .collect();
        sockets.sort_unstable();
        sockets.dedup();
        Some(per_socket * sockets.len().max(1) as u32)
    });
    let ram = fs::read_to_string("/proc/meminfo").ok().and_then(|s| {
        let line = s.lines().find(|l| l.starts_with("MemTotal:"))?;
        let kb = line.split_whitespace().nth(1)?.parse::<u64>().ok()?;
        Some(kb * 1024)
    });
    (cores, threads, ram)
}

fn macos_resources() -> (Option<u32>, Option<u32>, Option<u64>) {
    // one sysctl call for all three: `-n` prints one value per line, in the order asked
    let lines = sysctl_lines(&["hw.physicalcpu", "hw.logicalcpu", "hw.memsize"]);
    let num = |i: usize| lines.get(i).and_then(|v| v.trim().parse::<u64>().ok());
    (num(0).map(|v| v as u32), num(1).map(|v| v as u32), num(2))
}

fn windows_resources() -> (Option<u32>, Option<u32>, Option<u64>) {
    // one PowerShell start for all three: `wmic` is deprecated and missing from newer
    // Windows 11 builds, the CIM classes are in every supported one
    let script = "(Get-CimInstance Win32_Processor | Measure-Object NumberOfCores -Sum).Sum; \
                  (Get-CimInstance Win32_Processor | Measure-Object \
                   NumberOfLogicalProcessors -Sum).Sum; \
                  (Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory";
    let lines = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .ok()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let num = |i: usize| lines.get(i).and_then(|v| v.trim().parse::<u64>().ok());
    (num(0).map(|v| v as u32), num(1).map(|v| v as u32), num(2))
}

fn sysctl_lines(keys: &[&str]) -> Vec<String> {
    Command::new("sysctl")
        .arg("-n")
        .args(keys)
        .output()
        .ok()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default()
}

/// The CPU model name, from where each OS keeps it: `/proc/cpuinfo` on Linux,
/// `sysctl machdep.cpu.brand_string` on macOS, the registry through the stock
/// `reg.exe` on Windows. Nothing external is required on any of the three.
fn cpu_model() -> Option<String> {
    if cfg!(target_os = "linux") {
        let info = fs::read_to_string("/proc/cpuinfo").ok()?;
        let line = info.lines().find(|l| l.starts_with("model name"))?;
        let model = line.split(':').nth(1)?.trim();
        (!model.is_empty()).then(|| model.to_string())
    } else if cfg!(target_os = "macos") {
        let model = sysctl_lines(&["machdep.cpu.brand_string"])
            .into_iter()
            .next()?;
        (!model.is_empty()).then_some(model)
    } else if cfg!(target_os = "windows") {
        let out = Command::new("reg")
            .args([
                "query",
                r"HKLM\Hardware\Description\System\CentralProcessor\0",
                "/v",
                "ProcessorNameString",
            ])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        let line = text.lines().find(|l| l.contains("ProcessorNameString"))?;
        let model = line.split_whitespace().last()?.trim();
        (!model.is_empty()).then(|| model.to_string())
    } else {
        None
    }
}

/// The OS with its marketing name, again best effort per platform: `PRETTY_NAME`
/// from `/etc/os-release`, `sw_vers` on macOS, and the build number from `cmd /c
/// ver` on Windows — `10.0.22631` is "Windows 11 (build 22631)", `10.0.19045`
/// "Windows 10 (build 19045)". Everything else falls back to a plain name.
fn os_pretty() -> String {
    if cfg!(target_os = "linux") {
        let release = fs::read_to_string("/etc/os-release").ok();
        let pretty = release.as_deref().and_then(|s| {
            let line = s.lines().find(|l| l.starts_with("PRETTY_NAME="))?;
            let (_, name) = line.split_once('=')?;
            let name = name.trim_matches('"');
            (!name.is_empty()).then(|| name.to_string())
        });
        pretty.unwrap_or_else(|| "Linux".to_string())
    } else if cfg!(target_os = "macos") {
        let version = Command::new("sw_vers")
            .arg("-productVersion")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        if version.is_empty() {
            "macOS".to_string()
        } else {
            format!("macOS {version}")
        }
    } else if cfg!(target_os = "windows") {
        // `cmd /c ver` prints `Microsoft Windows [Version 10.0.22631.4460]`;
        // the build number is the third dot-separated part — 22000 and up is 11
        let build = Command::new("cmd")
            .args(["/c", "ver"])
            .output()
            .ok()
            .and_then(|o| {
                let text = String::from_utf8_lossy(&o.stdout).to_string();
                let triplet = text.split('[').nth(1)?.split(']').next()?;
                triplet
                    .split_whitespace()
                    .last()?
                    .split('.')
                    .nth(2)?
                    .parse::<u32>()
                    .ok()
            });
        match build {
            Some(b) if b >= 22000 => format!("Windows 11 (build {b})"),
            Some(b) => format!("Windows 10 (build {b})"),
            None => "Windows".to_string(),
        }
    } else {
        std::env::consts::OS.to_string()
    }
}
