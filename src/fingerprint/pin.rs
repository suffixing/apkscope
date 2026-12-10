//! Version pinning beyond Maven POMs: string banners and constants that survive R8
//! renaming (only string encryption removes them).
//!
//! Each pin is (matcher on the SDK id, extraction from the DEX string pool or native
//! bytes). Sources verified against real artifacts:
//!  - OkHttp 4.x: `okhttp3.OkHttp` holds `"okhttp"` + `"<version>"`, joined into the
//!    `okhttp/4.12.0` user-agent banner found in the string pool.
//!  - Firebase: `GlobalLibraryVersionRegistrar.registerVersion("<name>", "<version>")`
//!    — the literal pair sits in the DEX string pool of firebase-common; each
//!    firebase-* id pins the library named for it, not the first pair found.
//!  - Flutter: the Dart snapshot in `libapp.so` starts with magic `f5 f5 dc dc` then a
//!    32-character ASCII-hex snapshot version hash — [`flutter_snapshot`], the one
//!    reader `quick::flutter` shares.
//!  - React Native: `ReactNativeVersion.VERSION` is built from major/minor/patch
//!    integer constants; the companion banner `com.facebook.react:react-native:<v>`
//!    appears in the string pool of release builds.
//!
//! The banner probes read the pool through the scan pass: every prefix below is
//! registered in `scan`'s pool automaton with hit recording, and [`banner`] gets
//! the pool indices whose strings can still match — the same strings the old
//! full-pool scans would have stopped on, without walking the pool per SDK.

use std::fmt::Write as _;

use super::{Pool, scan::Plan};

/// Every pool prefix the banner table below looks for. `scan` registers these so
/// each probe reads only the strings that contain them; keep in sync with the
/// match arms in [`banner`] (the `banner_pins_every_prefix` test checks each arm
/// finds its prefix through the plan).
pub(super) const BANNER_PREFIXES: &[&str] = &[
    "applovin-sdk/",
    "bugsnag-android/",
    "coil/",
    "com.facebook.react:react-native:",
    "exoplayer/",
    "firebase-",
    "glide/",
    "kotlin/",
    "okhttp/",
    "react-native/",
    "retrofit/",
    "sentry-java/",
];

/// Extract a version banner from the DEX string pool for a curated SDK id,
/// reading only the pool strings the scan pass marked for each banner prefix.
/// Returns `(version, evidence-string)`.
pub fn banner(id: &str, pool: &Pool, plan: &Plan) -> Option<(String, String)> {
    match id {
        "okhttp" => semver_banner(pool, plan, &["okhttp/"]),
        "retrofit" => semver_banner(pool, plan, &["retrofit/"]),
        "flutter" => None, // pinned from libapp.so snapshot magic, see snapshot()
        "react_native" => semver_banner(
            pool,
            plan,
            &["react-native/", "com.facebook.react:react-native:"],
        ),
        "firebase_core" | "firebase_analytics" | "firebase_messaging" | "firebase_auth"
        | "crashlytics" => firebase_pairs(id, pool, plan),
        "kotlin" => kotlin_version(pool, plan),
        "applovin_max" => semver_banner(pool, plan, &["applovin-sdk/"]),
        "glide" => semver_banner(pool, plan, &["glide/"]),
        "coil" => semver_banner(pool, plan, &["coil/"]),
        "exoplayer" => semver_banner(pool, plan, &["exoplayer/"]),
        "sentry" => semver_banner(pool, plan, &["sentry-java/"]),
        "bugsnag" => semver_banner(pool, plan, &["bugsnag-android/"]),
        _ => None,
    }
}

/// `<prefix><major>.<minor>.<patch>` in the pool strings that contain the prefix;
/// the first plausible semver after each prefix wins. Prefers the longest prefix
/// when several match.
fn semver_banner(pool: &Pool, plan: &Plan, prefixes: &[&str]) -> Option<(String, String)> {
    let mut best: Option<(String, String)> = None;
    for p in prefixes {
        // the plan's hit indices are the pool strings containing `p`, in pool order
        for &i in plan.banner_hits(p) {
            let s = pool.str(i);
            let Some(at) = s.find(p) else { continue };
            let rest = &s[at + p.len()..];
            if let Some(v) = plausible_semver(rest) {
                let ev = format!("{p}{v}");
                if best.as_ref().is_none_or(|(_, e)| e.len() < ev.len()) {
                    best = Some((v.to_string(), ev));
                }
            }
        }
    }
    best
}

/// `x.y.z` (optionally `-qualifier`) at the start of `s`, digits only: three
/// non-empty numeric segments, so `1.2.` and `1..2` are rejected, `1.2.3-rc1`
/// cuts to `1.2.3`, and `1.2.3` followed by anything else (`4.12.0abc`, a
/// longer pool string) still yields `4.12.0`.
fn plausible_semver(s: &str) -> Option<&str> {
    let mut seg_digits = 0; // digits in the current (last) segment
    let mut dots = 0;
    let mut end = 0; // one past the last digit consumed
    for (i, c) in s.char_indices() {
        if c.is_ascii_digit() {
            seg_digits += 1;
            end = i + 1;
        } else if c == '.' {
            if seg_digits == 0 || dots == 2 {
                return None; // empty segment, or a fourth number: not a version
            }
            dots += 1;
            seg_digits = 0;
        } else if c == '-' && dots == 2 && seg_digits > 0 {
            return Some(&s[..end]); // qualifier: cut right after the last digit
        } else {
            break;
        }
    }
    (dots == 2 && seg_digits > 0).then_some(&s[..end])
}

/// Firebase `registerVersion("firebase-common", "20.4.2")` leaves literal pairs in
/// the pool: `<name>` / `<version>` adjacent in index order (they are loaded
/// consecutively). Each firebase id pins the library named for it — `firebase_core`
/// reads `firebase-common`, `firebase_analytics` reads `firebase-analytics` — not
/// whichever pair the scan found first. The scan pass hands us the pool indices
/// containing `firebase-`; the exact-name check still applies because a hit only
/// means *contains*.
fn firebase_pairs(id: &str, pool: &Pool, plan: &Plan) -> Option<(String, String)> {
    let lib = match id {
        "firebase_core" => "firebase-common",
        "firebase_analytics" => "firebase-analytics",
        "firebase_messaging" => "firebase-messaging",
        "firebase_auth" => "firebase-auth",
        "crashlytics" => "firebase-crashlytics",
        _ => return None,
    };
    let mut versions: Vec<&str> = Vec::new();
    for &i in plan.banner_hits("firebase-") {
        let s = pool.str(i);
        if s == lib
            && let Some(next) = pool.get(i + 1)
            && plausible_semver(next).is_some()
        {
            versions.push(next);
        }
    }
    let mut ev = String::new();
    versions.sort_unstable();
    versions.dedup();
    let first = *versions.first()?;
    write!(ev, "{lib} {first}").expect("formatting a version pair");
    // `version` is the bare version; the evidence line carries the name too
    Some((first.to_string(), ev))
}

/// `KotlinVersion(1, 9, 24)` compiles to constants, but the companion banner
/// `kotlin/1.9.24` or a `1.9.24-release-` string is usually in the pool.
fn kotlin_version(pool: &Pool, plan: &Plan) -> Option<(String, String)> {
    for &i in plan.banner_hits("kotlin/") {
        let s = pool.str(i);
        if let Some(at) = s.find("kotlin/") {
            let rest = &s[at + "kotlin/".len()..];
            if let Some(v) = plausible_semver(rest) {
                return Some((
                    v.to_string(),
                    s[at..at + "kotlin/".len() + v.len()].to_string(),
                ));
            }
        }
    }
    None
}

/// Dart snapshot hash from `libapp.so`: magic `f5 f5 dc dc`, then a 32-character
/// ASCII-hex version hash. The bytes are already hex, so they are read as ASCII
/// and kept as read — re-encoding them (`{b:02x}`) would print hex-of-hex. The
/// one reader `quick::flutter` shares; returns the hash's byte offset (the
/// printable features string follows it, which `quick` reads) with the hash.
pub fn flutter_snapshot(libapp: &[u8]) -> Option<(usize, String)> {
    let m = libapp
        .windows(4)
        .position(|w| w == [0xf5, 0xf5, 0xdc, 0xdc])?;
    let end = (m + 64).min(libapp.len().saturating_sub(32));
    let h = (m + 4..end).find(|&i| libapp[i..i + 32].iter().all(u8::is_ascii_hexdigit))?;
    let hash = std::str::from_utf8(&libapp[h..h + 32]).ok()?;
    Some((h, hash.to_string()))
}
