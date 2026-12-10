use super::*;

#[test]
fn attribute_escapes_as_aapt2_writes_and_reads_them() {
    // the text a string becomes, as apktool writes it too: a pathPattern's stored
    // `/.*\..*/.*` (one backslash) is two in the text
    assert_eq!(escape_attr("/.*\\..*/.*"), "/.*\\\\..*/.*");
    assert_eq!(escape_attr("a\nb\tc\\d"), "a\\nb\\tc\\\\d");
    // and what that text reads back as: `\\` is a backslash, `\n` and `\t` the characters,
    // `\uXXXX` its number, and a backslash before any other character only escapes the
    // backslash - the `\\.` of an intent filter's path stays one dot-escape in the stored
    // string only when the text has two
    assert_eq!(unescape_attr("/.*\\\\..*/.*"), "/.*\\..*/.*");
    assert_eq!(
        unescape_attr("a\\nb\\tc\\\\d\\u0041e\\rf\\zg"),
        "a\nb\tc\\dAerfzg"
    );
    // a number that is no character stays the letters it was
    assert_eq!(unescape_attr("\\uZZ.."), "uZZ..");
    // and a trailing backslash, which escapes nothing, is a backslash
    assert_eq!(unescape_attr("x\\"), "x\\");
}

#[test]
fn attribute_escapes_round_trip() {
    for s in [
        "plain",
        "/.*\\..*/.*",
        "a\\b\\\\c",
        "line1\nline2",
        "col\tsep",
        "\u{4e2d}\u{6587}",
        "mixed\n\\.\t\\\\\u{41}",
        "",
    ] {
        assert_eq!(unescape_attr(&escape_attr(s)), s, "round trip of {s:?}");
    }
}
