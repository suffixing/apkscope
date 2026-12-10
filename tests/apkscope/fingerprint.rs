//! Tests for `apkscope fingerprint`.
//!
//! Internal test module (sibling pattern: `#[cfg(test)] #[path = ...] mod tests;` in
//! `src/fingerprint/mod.rs`). Uses `crate::` paths because there is no `lib.rs`.
//!
//! The matcher is exercised end-to-end via the CLI on synthetic APKs (scripts/
//! synth_fake_apk.py); these tests cover the pure parts: catalog shape, category
//! parsing, snapshot stability, and diff keying.

use crate::fingerprint::{self, Category, Confidence, FINGERPRINTS, Pool, Signals, exodus};

use std::collections::BTreeSet;

#[test]
fn catalogs_are_nonempty_and_unique() {
    assert!(
        !FINGERPRINTS.is_empty(),
        "curated catalog should not be empty"
    );
    let mut ids: Vec<&str> = FINGERPRINTS.iter().map(|f| f.id).collect();
    ids.sort();
    let before = ids.len();
    ids.dedup();
    assert_eq!(
        ids.len(),
        before,
        "duplicate fingerprint ids in the curated catalog"
    );
    assert!(
        exodus::TRACKERS.len() > 400,
        "Exodus import should be substantial"
    );
    let mut names = exodus::TRACKERS.iter().map(|t| t.name).collect::<Vec<_>>();
    names.sort_unstable();
    // names may repeat across ids in the source; ids must not
    let mut tids = exodus::TRACKERS.iter().map(|t| t.id).collect::<Vec<_>>();
    tids.sort_unstable();
    tids.dedup();
    assert_eq!(tids.len(), exodus::TRACKERS.len(), "duplicate Exodus ids");
}

#[test]
fn catalog_entries_have_signals() {
    for fp in FINGERPRINTS {
        assert!(!fp.id.is_empty(), "entry with empty id");
        assert!(
            !fp.dex.is_empty()
                || !fp.native_libs.is_empty()
                || !fp.manifest_meta.is_empty()
                || !fp.assets.is_empty()
                || !fp.manifest_activities.is_empty(),
            "{} has no dex/native/meta/asset/activity signal",
            fp.id
        );
    }
    for t in exodus::TRACKERS {
        assert!(
            !t.alts.is_empty(),
            "Exodus tracker {} has no alternatives",
            t.name
        );
    }
}

#[test]
fn exodus_alternatives_are_slash_form() {
    // every alternative must be a slash-form package path or class fragment: no dots,
    // no leading/trailing slash, non-empty
    for t in exodus::TRACKERS {
        for a in t.alts {
            assert!(!a.is_empty(), "{}: empty alternative", t.name);
            assert!(
                !a.contains('.'),
                "{}: dot-form alternative {a} leaked through",
                t.name
            );
            assert!(
                !a.starts_with('/') && !a.ends_with('/'),
                "{}: bad edges in {a}",
                t.name
            );
        }
    }
}

#[test]
fn category_parse_roundtrips() {
    let all = [
        Category::Ads,
        Category::Analytics,
        Category::Crash,
        Category::Framework,
        Category::Integrity,
        Category::License,
        Category::Monetization,
        Category::Network,
        Category::Push,
        Category::Auth,
        Category::Media,
        Category::Storage,
        Category::Di,
        Category::Util,
        Category::Obfuscator,
    ];
    for c in all {
        assert_eq!(Category::parse(c.as_str()), Some(c));
    }
    assert_eq!(Category::parse("nonsense"), None);
}

#[test]
fn confidence_ordering_for_sort() {
    let rank = |c: Confidence| c.rank();
    assert!(rank(Confidence::Confirmed) < rank(Confidence::Strong));
    assert!(rank(Confidence::Strong) < rank(Confidence::Weak));
}

#[test]
fn snapshot_is_stable_and_ignores_weak() {
    // two detection sets that differ only in ordering hash the same; weak entries
    // and evidence details do not affect the snapshot
    let d = |id: &'static str, conf: Confidence| crate::fingerprint::Detection {
        id,
        category: Category::Ads,
        confidence: conf,
        version: None,
        evidence: vec![],
        origin: fingerprint::Origin::Curated,
        exodus_id: None,
    };
    let a = vec![d("x", Confidence::Confirmed), d("y", Confidence::Strong)];
    let b = vec![d("y", Confidence::Strong), d("x", Confidence::Confirmed)];
    assert_eq!(fingerprint::snapshot(&a), fingerprint::snapshot(&b));
    let with_weak = vec![
        d("x", Confidence::Confirmed),
        d("weakling", Confidence::Weak),
    ];
    let without = vec![d("x", Confidence::Confirmed)];
    assert_eq!(
        fingerprint::snapshot(&with_weak),
        fingerprint::snapshot(&without),
        "weak detections must not enter the snapshot"
    );
    let versioned = vec![crate::fingerprint::Detection {
        id: "x",
        category: Category::Ads,
        confidence: Confidence::Confirmed,
        version: Some("1.2.3".into()),
        evidence: vec![],
        origin: fingerprint::Origin::Curated,
        exodus_id: None,
    }];
    assert_ne!(
        fingerprint::snapshot(&versioned),
        fingerprint::snapshot(&a),
        "a pinned version must change the snapshot"
    );
}

#[test]
fn diff_buckets_by_id() {
    let d = |id: &'static str, v: Option<&str>| crate::fingerprint::Detection {
        id,
        category: Category::Ads,
        confidence: Confidence::Confirmed,
        version: v.map(str::to_string),
        evidence: vec![],
        origin: fingerprint::Origin::Curated,
        exodus_id: None,
    };
    let a = vec![
        d("kept", None),
        d("gone", None),
        d("same", Some("1.0.0")),
        d("bump", Some("1.0.0")),
    ];
    let b = vec![
        d("kept", None),
        d("added", None),
        d("same", Some("1.0.0")),
        d("bump", Some("1.1.0")),
    ];
    let (added, removed, changed) = fingerprint::diff(&a, &b);
    assert_eq!(added.iter().map(|d| d.id).collect::<Vec<_>>(), ["added"]);
    assert_eq!(removed.iter().map(|d| d.id).collect::<Vec<_>>(), ["gone"]);
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0].0.version.as_deref(), Some("1.0.0"));
    assert_eq!(changed[0].1.version.as_deref(), Some("1.1.0"));
}

#[test]
fn replaces_names_real_exodus_slugs() {
    // every slug a curated entry claims to subsume must exist in the Exodus list:
    // a typo there would silently stop dropping the twin — the failure mode the
    // format audit of one patch-file corpus counted by the hundred
    let slugs: BTreeSet<&str> = exodus::TRACKERS.iter().map(|t| t.slug).collect();
    let mut named = 0;
    for fp in FINGERPRINTS {
        for slug in fp.replaces {
            assert!(
                slugs.contains(slug),
                "{}: replaces unknown slug {slug}",
                fp.id
            );
            named += 1;
        }
    }
    assert!(
        named > 20,
        "the overlap map should name every twin ({named} so far)"
    );
}

#[test]
fn all_keeps_exodus_only_trackers_next_to_curated_hits() {
    // `com/appsee` (an Exodus-only tracker: no curated twin) next to a curated
    // `com/facebook/...` hit — the fixture the package-shape rules got wrong
    // (two roots under one parent looked like one SDK, so --all silently hid
    // appsee, pangle, brightcove, hockeyapp, the facebook analytics/share/places
    // set...). --all must keep every detection its map does not explicitly drop,
    // so it never reports fewer distinct SDKs than --exodus.
    let s = Signals {
        class_names: vec![
            "com/appsee/AppSee".into(),
            "com/appsee/Recorder".into(),
            "com/appsee/Plugin".into(),
            "com/facebook/ads/AdView".into(),
            "com/facebook/ads/AudienceNetworkActivity".into(),
        ],
        permissions: Default::default(),
        activities: Default::default(),
        services: Default::default(),
        meta_keys: Default::default(),
        native_libs: Default::default(),
        jni_targets: Default::default(),
        entries: vec![],
        maven: Default::default(),
        obf_ratio: 0.0,
        pool: Pool::from_strs(&[""]),
        dart_snapshot: None,
    };
    let mut plan = crate::fingerprint::scan::Plan::build(fingerprint::Catalog::Both, None, false);
    plan.run(&s);
    // --exodus: every Exodus tracker that matches
    let exodus_only: BTreeSet<&str> = exodus::TRACKERS
        .iter()
        .filter_map(|t| fingerprint::match_exodus(t, &s, &plan))
        .map(|d| d.id)
        .collect();
    // --all: both catalogs, then the explicit replaces drop — the same steps
    // `analyze` takes
    let mut all = Vec::new();
    for fp in FINGERPRINTS {
        if let Some(d) = fingerprint::match_curated(fp, &s, &plan) {
            all.push(d);
        }
    }
    for t in exodus::TRACKERS {
        if let Some(d) = fingerprint::match_exodus(t, &s, &plan) {
            all.push(d);
        }
    }
    fingerprint::drop_replaced(&mut all);
    let both: BTreeSet<&str> = all.iter().map(|d| d.id).collect();
    // appsee has no curated twin: it must survive --all's overlap drop
    assert!(exodus_only.contains("appsee"), "--exodus should see appsee");
    assert!(
        both.contains("appsee"),
        "--all must not hide the Exodus-only tracker"
    );
    // the curated Facebook entry reports once, its Exodus twin does not
    assert!(both.contains("facebook_audience_network"));
    assert!(
        !both.contains("facebook_ads"),
        "the curated twin subsumes it"
    );
    // and --all never reports fewer distinct SDKs than --exodus
    assert!(
        both.len() >= exodus_only.len(),
        "--all {both:?} reported fewer SDKs than --exodus {exodus_only:?}"
    );
}

#[test]
fn banner_pins_okhttp_and_firebase() {
    use crate::fingerprint::pin;
    let pool = Pool::from_strs(&["some string", "okhttp/4.12.0", "another"]);
    let mut plan = crate::fingerprint::scan::Plan::build(fingerprint::Catalog::Curated, None, true);
    plan.scan_haystack(&pool);
    let (v, ev) = pin::banner("okhttp", &pool, &plan).expect("okhttp banner should pin");
    assert_eq!(v, "4.12.0");
    assert_eq!(ev, "okhttp/4.12.0");

    // each firebase id pins the library named for it — not the first pair found —
    // and `version` carries the bare version, the evidence line the name too
    let fb = Pool::from_strs(&["firebase-common", "20.4.2", "firebase-analytics", "21.5.0"]);
    let mut fb_plan =
        crate::fingerprint::scan::Plan::build(fingerprint::Catalog::Curated, None, true);
    fb_plan.scan_haystack(&fb);
    let (v, ev) = pin::banner("firebase_core", &fb, &fb_plan).expect("firebase_core should pin");
    assert_eq!(v, "20.4.2");
    assert_eq!(ev, "firebase-common 20.4.2");
    let (v, ev) =
        pin::banner("firebase_analytics", &fb, &fb_plan).expect("firebase_analytics should pin");
    assert_eq!(v, "21.5.0");
    assert_eq!(ev, "firebase-analytics 21.5.0");
    // crashlytics has no firebase-crashlytics pair in this pool: no version, not
    // the commons version
    assert_eq!(pin::banner("crashlytics", &fb, &fb_plan), None);

    // an incomplete version is not a version: `4.12.` never pins
    let partial = Pool::from_strs(&["okhttp/4.12."]);
    let mut p = crate::fingerprint::scan::Plan::build(fingerprint::Catalog::Curated, None, true);
    p.scan_haystack(&partial);
    assert_eq!(pin::banner("okhttp", &partial, &p), None);
}

#[test]
fn banner_pins_every_prefix() {
    // every banner arm must find its prefix through the scan pass: the pool has
    // one plausible entry per prefix in `BANNER_PREFIXES` (firebase needs its
    // adjacent version string), so an arm probing an unregistered prefix would
    // miss its own pin
    use crate::fingerprint::pin;
    let mut pool: Vec<String> = Vec::new();
    for p in pin::BANNER_PREFIXES {
        if *p == "firebase-" {
            // every firebase library named for an id needs its pair in the pool:
            // each id pins the library named for it, not the first pair found
            for lib in [
                "firebase-common",
                "firebase-analytics",
                "firebase-messaging",
                "firebase-auth",
                "firebase-crashlytics",
            ] {
                pool.push(lib.to_string());
                pool.push("1.2.3".to_string());
            }
        } else {
            pool.push(format!("{p}1.2.3"));
        }
    }
    let pool = Pool::from_strs(&pool);
    let mut plan = crate::fingerprint::scan::Plan::build(fingerprint::Catalog::Curated, None, true);
    plan.scan_haystack(&pool);
    for id in [
        "okhttp",
        "retrofit",
        "react_native",
        "firebase_core",
        "firebase_analytics",
        "firebase_messaging",
        "firebase_auth",
        "crashlytics",
        "kotlin",
        "applovin_max",
        "glide",
        "coil",
        "exoplayer",
        "sentry",
        "bugsnag",
    ] {
        assert!(
            pin::banner(id, &pool, &plan).is_some(),
            "{id} should pin through the plan's banner hits"
        );
    }
    // flutter is pinned from the snapshot magic, not the pool
    assert_eq!(pin::banner("flutter", &pool, &plan), None);
}

#[test]
fn flutter_snapshot_reader_reads_the_hash_once() {
    // a libapp.so header fixture: the magic, the length/kind fields, then the
    // 32-character ASCII-hex version hash followed by the features string. The
    // hash bytes are already hex — the one reader must return them as read; the
    // old `{b:02x}` re-encoding printed 64 characters of hex-of-hex
    use crate::fingerprint::pin;
    let mut libapp = Vec::new();
    libapp.extend_from_slice(&[0u8; 12]); // ELF prologue
    libapp.extend_from_slice(&[0xf5, 0xf5, 0xdc, 0xdc]); // the Dart snapshot magic
    libapp.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2]); // length / kind fields
    libapp.extend_from_slice(b"243afbcf83e1a5b2b7f9e8a0a1b2c3d4"); // the hash
    libapp.extend_from_slice(b"x64 release"); // the features string follows
    let (at, hash) = pin::flutter_snapshot(&libapp).expect("the fixture hash should be found");
    assert_eq!(at, 24);
    assert_eq!(hash, "243afbcf83e1a5b2b7f9e8a0a1b2c3d4");
    assert_eq!(hash.len(), 32, "hex-of-hex would be 64 characters");
    // no snapshot magic: no hash
    assert!(pin::flutter_snapshot(b"not a dart snapshot").is_none());
}

#[test]
fn list_catalog_mentions_both_catalogs() {
    let lines = fingerprint::list_catalog(fingerprint::Catalog::Curated, None);
    assert!(lines.iter().any(|l| l.contains("curated")));
    assert!(lines.iter().any(|l| l.contains("Exodus")));
    assert!(lines.iter().any(|l| l.contains("exodus-privacy.eu.org")));
    // --all lists the Exodus names, not just the counts
    let all = fingerprint::list_catalog(fingerprint::Catalog::Both, None);
    assert!(
        all.len() > lines.len(),
        "--all should list more rows than the curated-only catalog"
    );
    // --category filters both halves
    let ads = fingerprint::list_catalog(fingerprint::Catalog::Both, Some(Category::Ads));
    assert!(ads.iter().any(|l| l.contains("ads (")));
    assert!(!ads.iter().any(|l| l.contains("framework (")));
}

#[test]
fn json_catalog_is_valid_object_shape() {
    let j = fingerprint::json_catalog(fingerprint::Catalog::Curated, None);
    assert!(
        j.starts_with("{\n"),
        "JSON catalog should be an object, got: {}",
        &j[..30]
    );
    assert!(j.contains("\"counts\":"));
    assert!(j.contains("\"curated\": ["));
    assert!(j.contains("\"exodus_license\": \"ODbL 1.0"));
    assert!(j.trim_end().ends_with('}'), "should close the object");
    // every double quote balanced — cheap structural check without a JSON crate
    assert_eq!(
        j.matches('"').count() % 2,
        0,
        "unbalanced quotes in json_catalog"
    );
    let both = fingerprint::json_catalog(fingerprint::Catalog::Both, None);
    assert!(both.contains("\"exodus\": ["));
    assert!(both.contains("\"exodus_id\":"));
}

#[test]
fn json_report_is_valid_object_shape() {
    let d = |id: &'static str| crate::fingerprint::Detection {
        id,
        category: Category::Ads,
        confidence: Confidence::Confirmed,
        version: Some("1.0.0".into()),
        evidence: vec![],
        origin: fingerprint::Origin::Curated,
        exodus_id: None,
    };
    let an = crate::fingerprint::Analysis {
        detections: vec![d("x"), d("y")],
        obf_ratio: 0.75,
        file: "app.apk".into(),
    };
    let j = fingerprint::json_report(&an);
    assert!(j.starts_with("{\n"), "report should be an object");
    assert!(j.contains("\"file\": \"app.apk\""));
    assert!(j.contains("\"count\": 2"));
    assert!(j.contains("\"obfuscation\": \"heavy\""));
    assert!(j.contains("\"sdks\": ["));
    assert!(j.contains("\"version\": \"1.0.0\""));
    assert_eq!(
        j.matches('"').count() % 2,
        0,
        "unbalanced quotes in json_report"
    );
    assert!(j.trim_end().ends_with('}'));
}

#[test]
fn elf_symbol_evidence_is_capped_in_text_report() {
    let ev = |kind: &'static str, value: &str| crate::fingerprint::Evidence {
        kind,
        value: value.to_string(),
        count: 1,
    };
    let d = crate::fingerprint::Detection {
        id: "androidx",
        category: Category::Framework,
        confidence: Confidence::Confirmed,
        version: None,
        evidence: (0..10)
            .map(|i| {
                ev(
                    "elf_symbol",
                    &format!("Java_androidx_camera_Core_native{i}"),
                )
            })
            .chain([ev("dex_package", "Landroidx/")])
            .collect(),
        origin: fingerprint::Origin::Curated,
        exodus_id: None,
    };
    let an = crate::fingerprint::Analysis {
        detections: vec![d],
        obf_ratio: 0.0,
        file: "app.apk".into(),
    };
    let lines = fingerprint::text_report(&an, false);
    let sym_lines = lines.iter().filter(|l| l.contains("elf_symbol")).count();
    assert_eq!(sym_lines, 3, "elf_symbol evidence should cap at 3 lines");
    assert!(
        lines.iter().any(|l| l.contains("x7 more JNI symbols")),
        "the capped tail should count the rest, got:\n{}",
        lines.join("\n")
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("SDK") && l.contains("CATEGORY")),
        "report should have a header row"
    );
    assert!(
        lines.iter().all(|l| l == l.trim_end()),
        "no trailing whitespace"
    );
    assert!(
        !lines.iter().any(|l| l.contains('\u{2014}')),
        "report must stay ASCII for non-UTF8 consoles"
    );
}
