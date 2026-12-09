use super::*;

#[test]
fn detects_obfuscated_names() {
    for n in ["a", "b0", "zza", "zzbx", "if", "A", "1x"] {
        assert!(obfuscated(n), "{n}");
    }
    for n in ["id", "x", "onCreate", "LoginActivity", "<init>", "abc"] {
        assert!(!obfuscated(n), "{n}");
    }
    assert_eq!(
        package("a/b0/okhttp3/ui/h"),
        "pkg_a/pkg_b0/okhttp3/ui/pkg_h"
    );
    assert_eq!(cap("a0"), "A0");
    assert_ne!(ident("a"), ident("A"));
}

/// A malformed DEX can name a class "" or end a name in a multi-byte character with no `;`:
/// a user-rename lookup once sliced at `len - 1` and panicked `info`, `decompile` and `scan`.
/// A renamed name is also one shared copy, not a new leaked string per lookup.
#[test]
fn user_renames_survive_bad_descriptors_and_are_shared() {
    let mut n = Notes::default();
    n.classes
        .insert("Lzz/apkscope/Outer;".into(), "Lzz/apkscope/Named;".into());
    set_notes(n);
    assert_eq!(class(""), None);
    assert_eq!(class("Lzz/\u{e9}"), None);
    let a = class("Lzz/apkscope/Outer$Inner;").unwrap();
    assert_eq!(a, "Lzz/apkscope/Named$Inner;");
    let b = class("Lzz/apkscope/Outer$Inner;").unwrap();
    assert!(std::ptr::eq(a, b), "one copy per name");
}
