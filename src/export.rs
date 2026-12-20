//! `apkscope export`: APK -> Gradle project (sources + resources).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::dex::{self, Dex};
use crate::java;

pub use apkscope_core::apk::{Apk, open};

const RESERVED: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3",
];

/// Unique, filesystem-safe path for a class. Obfuscated `a` and `A` collide on Windows/macOS,
/// so names are de-duplicated case-insensitively.
fn class_path(desc: &str, taken: &Mutex<HashSet<String>>) -> PathBuf {
    let inner = desc
        .strip_prefix('L')
        .and_then(|s| s.strip_suffix(';'))
        .unwrap_or(desc);
    let safe: Vec<String> = inner
        .split('/')
        .map(|p| {
            let p: String = p
                .chars()
                .map(|c| {
                    if c.is_alphanumeric() || "$_-".contains(c) {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            if RESERVED.contains(&p.to_lowercase().as_str()) {
                format!("{p}_")
            } else {
                p
            }
        })
        .collect();
    let base = safe.join("/");
    let mut taken = taken.lock().unwrap();
    let mut path = base.clone();
    let mut n = 1;
    while !taken.insert(path.to_lowercase()) {
        n += 1;
        path = format!("{base}_{n}");
    }
    PathBuf::from(path + ".java")
}

/// Decompile every class into `src_dir`, in parallel. Returns (classes written, classes failed).
pub fn sources(dex: &[(String, Vec<u8>)], src_dir: &Path, deobf: bool) -> (usize, usize) {
    let dexes: Vec<Dex> = dex
        .iter()
        .filter_map(|(n, b)| Dex::parse(b).map_err(|e| eprintln!("{n}: {e}")).ok())
        .collect();
    if deobf {
        crate::deobf::init(&dexes);
    }
    crate::imports::init(&dexes);
    // (dex, class) jobs; a class defined twice keeps its first definition
    let mut seen = HashSet::new();
    let mut jobs = Vec::new();
    for (d, dex) in dexes.iter().enumerate() {
        let nest = dex.nesting();
        for (c, parent) in nest.parent.iter().enumerate() {
            // inner classes are written inside their outer class's file
            if parent.is_some() {
                continue;
            }
            if let Ok(desc) = dex.class_descriptor(c)
                && seen.insert(desc)
            {
                jobs.push((d, c));
            }
        }
    }
    drop(seen);
    let next = AtomicUsize::new(0);
    let failed = AtomicUsize::new(0);
    let taken = Mutex::new(HashSet::new());
    // one pool worker stays free for the writer thread, as before
    let (tx, rx) = std::sync::mpsc::sync_channel::<(PathBuf, String)>(256);
    std::thread::scope(|s| {
        let failed_w = &failed;
        s.spawn(move || {
            let mut made = HashSet::new();
            for (path, text) in rx {
                if let Some(dir) = path.parent()
                    && made.insert(dir.to_path_buf())
                {
                    let _ = fs::create_dir_all(dir);
                }
                if let Err(e) = fs::write(&path, text) {
                    eprintln!("{}: {e}", path.display());
                    failed_w.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
        // decompile on the pool, write from one thread: parallel file creation is slower on NTFS
        let pool = crate::pool::get();
        pool.in_place_scope(|ps| {
            for _ in 0..pool.current_num_threads().saturating_sub(1).max(1) {
                let tx = tx.clone();
                let (next, jobs, dexes, failed, taken) = (&next, &jobs, &dexes, &failed, &taken);
                ps.spawn(move |_| {
                    loop {
                        let k = next.fetch_add(1, Ordering::Relaxed);
                        let Some(&(d, c)) = jobs.get(k) else { break };
                        let dex = &dexes[d];
                        let Ok(desc) = dex.class_descriptor(c) else {
                            continue;
                        };
                        let text = java::class(dex, c).unwrap_or_else(|e| {
                            failed.fetch_add(1, Ordering::Relaxed);
                            format!(
                                "/* class {} failed: {e} */
",
                                dex::java_name(&desc)
                            )
                        });
                        let desc = crate::deobf::class(&desc).unwrap_or(&desc);
                        let _ = tx.send((src_dir.join(class_path(desc, taken)), text));
                    }
                });
            }
        });
        drop(tx);
    });
    (jobs.len(), failed.into_inner())
}

#[derive(Default)]
pub struct ResStats {
    pub values: usize,
    pub files: usize,
    pub xml_decoded: usize,
    pub other: usize,
}

fn write(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(d) = path.parent() {
        fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    fs::write(path, data).map_err(|e| format!("{}: {e}", path.display()))
}

/// Manifest, res/ (values + files with their real names), assets/ and native libs into `main_dir`.
pub fn resources<R: std::io::Read + std::io::Seek>(
    apk: &mut Apk<R>,
    main_dir: &Path,
) -> Result<(ResStats, Option<Manifest>), String> {
    let mut st = ResStats::default();
    let mut manifest = None;
    for (path, data) in apkscope_core::resources::decode(apk)? {
        if path == "AndroidManifest.xml" {
            manifest = Some(Manifest::from_xml(&String::from_utf8_lossy(&data)));
        } else if path.starts_with("res/values") {
            st.values += 1;
        } else {
            st.files += 1;
            if data.starts_with(b"<?xml") {
                st.xml_decoded += 1;
            }
        }
        write(&main_dir.join(&path), &data)?;
    }
    // assets and native libraries are copied as-is
    let names_in_zip: Vec<String> = apk
        .zip
        .file_names()
        .filter_map(|n| n.ok().map(|n| n.into_owned()))
        .collect();
    for name in names_in_zip {
        let dest = if let Some(rest) = name.strip_prefix("assets/") {
            main_dir.join("assets").join(rest)
        } else if let Some(rest) = name.strip_prefix("lib/") {
            main_dir.join("jniLibs").join(rest)
        } else {
            continue;
        };
        if name.ends_with('/') || name.contains("..") {
            continue; // directory entries; never write outside the output folder
        }
        if let Some(data) = apk.read(&name) {
            write(&dest, &data)?;
            st.other += 1;
        }
    }
    Ok((st, manifest))
}

#[derive(Default, Debug, PartialEq)]
pub struct Manifest {
    pub package: String,
    pub min_sdk: String,
    pub target_sdk: String,
    pub version_code: String,
    pub version_name: String,
}

impl Manifest {
    fn from_xml(text: &str) -> Manifest {
        // attribute values from the decoded text; first occurrence wins
        let attr = |key: &str| -> String {
            text.find(&format!("{key}=\"")).map_or(String::new(), |i| {
                let rest = &text[i + key.len() + 2..];
                rest[..rest.find('"').unwrap_or(0)].to_string()
            })
        };
        Manifest {
            package: attr("package"),
            min_sdk: attr("android:minSdkVersion"),
            target_sdk: attr("android:targetSdkVersion"),
            version_code: attr("android:versionCode"),
            version_name: attr("android:versionName"),
        }
    }
}

/// settings.gradle, build.gradle and app/build.gradle for Android Studio.
pub fn gradle(root: &Path, m: &Manifest) -> Result<(), String> {
    let or = |v: &str, d: &str| {
        if v.is_empty() {
            d.to_string()
        } else {
            v.to_string()
        }
    };
    let name = m
        .package
        .rsplit('.')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("app");
    write(
        &root.join("settings.gradle"),
        format!(
            "rootProject.name = '{name}'
include ':app'
"
        )
        .as_bytes(),
    )?;
    write(
        &root.join("build.gradle"),
        b"// Decompiled by apkscope. Sources are reconstructed and may not compile as-is.
plugins {
    id 'com.android.application' version '8.5.0' apply false
}
",
    )?;
    let target = or(&m.target_sdk, "34");
    let app = format!(
        "plugins {{
    id 'com.android.application'
}}

android {{
    namespace '{pkg}'
    compileSdk {target}

    defaultConfig {{
        applicationId '{pkg}'
        minSdk {min}
        targetSdk {target}
        versionCode {code}
        versionName '{vname}'
    }}
}}
",
        pkg = or(&m.package, "app"),
        min = or(&m.min_sdk, "21"),
        code = or(&m.version_code, "1"),
        vname = or(&m.version_name, "1.0"),
    );
    write(&root.join("app/build.gradle"), app.as_bytes())
}

#[cfg(test)]
#[path = "../tests/apkscope/export.rs"]
mod tests;

/// Rebuild `src` with `edits` into the file `output`, then sign it with `key` if there is one.
/// `android:minSdkVersion` of the APK being built: from a manifest the edits put in, else the
/// source's.
pub fn min_sdk(src: &str, edits: &apkscope_core::rebuild::Edits) -> Option<u32> {
    let data = match edits.get("AndroidManifest.xml") {
        Some(Some(d)) => d.clone(),
        _ => crate::quick::read_entry(src, "AndroidManifest.xml").ok()??,
    };
    let text = apkscope_core::res::decode_xml(&data, None).ok()?;
    let at = text.find("minSdkVersion=\"")? + "minSdkVersion=\"".len();
    text[at..].split('"').next()?.parse().ok()
}

/// A v1 signature is needed when the app can run on Android 5-6 (API < 24); an app that names
/// no minSdkVersion runs everywhere.
pub fn needs_v1(src: &str, edits: &apkscope_core::rebuild::Edits) -> bool {
    min_sdk(src, edits).is_none_or(|m| m < 24)
}

/// The APK is written beside `output` and moved over it when it is whole, so `output` may be
/// `src` and a build that fails leaves nothing behind. How many bytes it is.
pub fn write_apk(
    src: &str,
    edits: &apkscope_core::rebuild::Edits,
    output: &std::path::Path,
    key: Option<&apkscope_core::apksign::Key>,
) -> Result<u64, String> {
    let mut part = output.as_os_str().to_owned();
    part.push(".part");
    let part = std::path::PathBuf::from(part);
    let failed = |e: std::io::Error| format!("{}: {e}", output.display());
    let mut file = std::fs::File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&part)
        .map_err(failed)?;
    let built = (|| {
        let size = apkscope_core::rebuild::rebuild(src, edits, std::io::BufWriter::new(&mut file))?;
        match key {
            // Android 5-6 check only a v1 (JAR) signature: add one when the app runs there
            Some(key) => apkscope_core::apksign::sign_with(&mut file, key, needs_v1(src, edits)),
            None => Ok(size),
        }
    })();
    let size = built.inspect_err(|_| {
        let _ = std::fs::remove_file(&part);
    })?;
    std::fs::rename(&part, output).map_err(failed)?;
    Ok(size)
}
