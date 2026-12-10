use super::*;

#[test]
fn class_paths_are_unique_and_safe() {
    let taken = Mutex::new(HashSet::new());
    assert_eq!(
        class_path("Lcom/a/B;", &taken),
        PathBuf::from("com/a/B.java")
    );
    assert_eq!(
        class_path("Lcom/a/b;", &taken),
        PathBuf::from("com/a/b_2.java")
    );
    assert_eq!(
        class_path("Lcon/Aux;", &taken),
        PathBuf::from("con_/Aux_.java")
    );
}

#[test]
fn manifest_fields() {
    let m = Manifest::from_xml(
        "<manifest package=\"a.b\" android:versionCode=\"7\">
<uses-sdk android:minSdkVersion=\"24\" android:targetSdkVersion=\"34\" />",
    );
    assert_eq!(
        (
            m.package.as_str(),
            m.min_sdk.as_str(),
            m.target_sdk.as_str(),
            m.version_code.as_str()
        ),
        ("a.b", "24", "34", "7")
    );
}

/// A sample bundle on disk: three real inner APKs (rebuild parses each as a zip) plus a
/// non-APK file, the base stored the way bundle tools keep it. Where the bundle was written.
fn sample_bundle(dir: &std::path::Path, name: &str) -> std::path::PathBuf {
    use std::io::Write;
    let inner = |name: &str, entry: &str, data: &[u8]| {
        let mut w = zip::ZipWriter::new(std::fs::File::create(dir.join(name)).unwrap());
        w.start_file(entry, zip::write::SimpleFileOptions::default())
            .unwrap();
        w.write_all(data).unwrap();
        w.finish().unwrap();
    };
    inner("base.apk", "classes.dex", b"base code");
    inner(
        "split_config.arm64_v8a.apk",
        "lib/arm64-v8a/libapp.so",
        b"native",
    );
    inner(
        "split_config.xxhdpi.apk",
        "res/drawable-xhdpi/icon.png",
        b"icon",
    );
    let bundle = dir.join(name);
    let mut z = zip::ZipWriter::new(std::fs::File::create(&bundle).unwrap());
    let stored =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    let mut put = |name: &str, method: zip::write::SimpleFileOptions| {
        z.start_file(name, method).unwrap();
        std::io::copy(&mut std::fs::File::open(dir.join(name)).unwrap(), &mut z).unwrap();
    };
    put("base.apk", stored); // bundle tools store the base split uncompressed
    put(
        "split_config.arm64_v8a.apk",
        zip::write::SimpleFileOptions::default(),
    );
    put(
        "split_config.xxhdpi.apk",
        zip::write::SimpleFileOptions::default(),
    );
    z.start_file("manifest.json", zip::write::SimpleFileOptions::default())
        .unwrap();
    z.write_all(br#"{"name":"sample"}"#).unwrap();
    z.finish().unwrap();
    bundle
}

/// `write_bundle` rebuilds a bundle whole: the base split with the edits, every other split
/// kept — `build` on a `.xapk` / `.apkm` used to drop them — and the bundle's non-APK files
/// copied as they are. Unsigned here; the signed case is below.
#[test]
fn write_bundle_keeps_every_split() {
    use std::io::Read;
    let dir = std::env::temp_dir().join(format!("apkscope-bundle-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let bundle = sample_bundle(&dir, "sample.apkm");
    // what build does: prepare extracts the base, write_bundle repacks the whole bundle
    let base = crate::search::prepare(bundle.to_str().unwrap()).unwrap();
    let mut edits = apkscope_core::rebuild::Edits::new();
    edits.insert("added.txt".into(), Some(b"new".to_vec()));
    let out = dir.join("built.xapk");
    let (size, apks, lines) =
        write_bundle(bundle.to_str().unwrap(), &base, &edits, &out, None).unwrap();
    assert!(size > 0);
    assert_eq!(apks, 3);
    assert!(lines.is_empty(), "no key: nothing to verify: {lines:?}");
    let mut z = zip::ZipArchive::new(std::fs::File::open(&out).unwrap()).unwrap();
    let names: Vec<String> = z.file_names().flatten().map(|n| n.into_owned()).collect();
    for n in [
        "base.apk",
        "split_config.arm64_v8a.apk",
        "split_config.xxhdpi.apk",
        "manifest.json",
    ] {
        assert!(names.contains(&n.to_string()), "missing {n}");
    }
    let read_entry = |z: &mut zip::ZipArchive<std::fs::File>, name: &str| {
        let mut d = Vec::new();
        z.by_name(name).unwrap().read_to_end(&mut d).unwrap();
        d
    };
    let inner_entry = |z: &mut zip::ZipArchive<std::io::Cursor<Vec<u8>>>, name: &str| {
        let mut d = Vec::new();
        z.by_name(name).unwrap().read_to_end(&mut d).unwrap();
        d
    };
    // no key: the splits are copied as they are
    assert_eq!(
        read_entry(&mut z, "split_config.arm64_v8a.apk"),
        std::fs::read(dir.join("split_config.arm64_v8a.apk")).unwrap()
    );
    assert_eq!(
        read_entry(&mut z, "split_config.xxhdpi.apk"),
        std::fs::read(dir.join("split_config.xxhdpi.apk")).unwrap()
    );
    assert_eq!(read_entry(&mut z, "manifest.json"), br#"{"name":"sample"}"#);
    // the base was rebuilt: the edit is in, what was there stayed
    let base_bytes = read_entry(&mut z, "base.apk");
    let mut base_zip = zip::ZipArchive::new(std::io::Cursor::new(base_bytes)).unwrap();
    assert_eq!(inner_entry(&mut base_zip, "added.txt"), b"new");
    assert_eq!(inner_entry(&mut base_zip, "classes.dex"), b"base code");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The signed bundle: every APK in it is re-signed with the same key — an untouched split
/// would keep the old signer and `adb install-multiple` refuses a set whose signers differ —
/// and each verifies on its own, v1 included (the base names no minSdkVersion, so the app may
/// run on Android 5-6 and the splits take the base's v1 decision).
#[test]
fn write_bundle_signs_every_split() {
    let dir = std::env::temp_dir().join(format!("apkscope-bundle-signed-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let bundle = sample_bundle(&dir, "signed.apkm");
    let base = crate::search::prepare(bundle.to_str().unwrap()).unwrap();
    let out = dir.join("signed.xapk");
    let key = apkscope_core::apksign::generate("apkscope bundle").unwrap();
    let (size, apks, lines) = write_bundle(
        bundle.to_str().unwrap(),
        &base,
        &Default::default(),
        &out,
        Some(&key),
    )
    .unwrap();
    assert!(size > 0);
    assert_eq!(apks, 3);
    // one verify line per scheme per APK, each naming its APK; a v1 line carries a count:
    // "v1: verified (1 entries, SHA-256)"
    assert_eq!(lines.len(), 9, "{lines:?}");
    for line in &lines {
        let (name, rest) = line.split_once(": ").expect("name: rest");
        assert!(
            [
                "base.apk",
                "split_config.arm64_v8a.apk",
                "split_config.xxhdpi.apk"
            ]
            .contains(&name)
                && (rest == "v2: verified"
                    || rest == "v3: verified"
                    || rest.starts_with("v1: verified")),
            "{lines:?}"
        );
    }
    // each APK verifies on its own, outside the bundle
    let mut z = zip::ZipArchive::new(std::fs::File::open(&out).unwrap()).unwrap();
    for name in [
        "base.apk",
        "split_config.arm64_v8a.apk",
        "split_config.xxhdpi.apk",
    ] {
        let apk = dir.join("check.apk");
        let mut f = std::fs::File::create(&apk).unwrap();
        std::io::copy(&mut z.by_name(name).unwrap(), &mut f).unwrap();
        drop(f);
        assert!(
            apkscope_core::apksign::verify(apk.to_str().unwrap())
                .unwrap()
                .iter()
                .all(|l| l.contains("verified")),
            "{name}: {}",
            apkscope_core::apksign::verify(apk.to_str().unwrap())
                .unwrap()
                .join(", ")
        );
        let _ = std::fs::remove_file(&apk);
    }
    let _ = std::fs::remove_dir_all(&dir);
}
