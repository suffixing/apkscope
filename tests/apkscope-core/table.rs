use super::*;

fn pool(utf8: bool, strings: &[&str]) -> StringPool {
    StringPool {
        utf8,
        sorted: false,
        strings: strings.iter().map(|s| s.to_string()).collect(),
        styles: vec![],
    }
}

fn simple(flags: u16, key: u32, ty: u8, data: u32) -> Option<Entry> {
    Some(Entry {
        flags,
        key,
        value: EntryValue::Simple(Value { ty, data }),
    })
}

/// A table with every layout the writer knows: both pool encodings, styles, a string
/// outside the BMP, dense, sparse and 16-bit-offset types, compact, weak and complex
/// entries, and a chunk kept as read.
fn sample(utf8: bool) -> Table {
    let mut strings = pool(
        utf8,
        &["plain", "bold text", "b", "emoji 😀", &"x".repeat(200)],
    );
    strings.styles = vec![
        vec![],
        vec![Span {
            name: 2,
            first: 0,
            last: 3,
        }],
    ];
    let mut config = vec![0u8; 64];
    config[0] = 64;
    let mut night = config.clone();
    night[29] = 0x20;
    let ty = |flags, config: &Vec<u8>, entries| {
        Chunk::Type(Type {
            id: 1,
            flags,
            reserved: 0,
            config: config.clone(),
            entries,
        })
    };
    Table {
        strings,
        packages: vec![Package {
            id: 0x7f,
            name: "com.example".into(),
            last_public_type: 0,
            last_public_key: 0,
            type_id_offset: 0,
            types: pool(utf8, &["string", "style"]),
            keys: pool(utf8, &["a", "b", "c", "theme"]),
            chunks: vec![
                Chunk::Spec(Spec {
                    id: 1,
                    res0: 0,
                    res1: 3,
                    flags: vec![0, 0x200, 0],
                }),
                ty(
                    0,
                    &config,
                    vec![simple(0, 0, 3, 0), None, simple(Entry::PUBLIC, 2, 3, 1)],
                ),
                ty(
                    Type::SPARSE,
                    &night,
                    vec![None, simple(Entry::COMPACT, 1, 3, 3)],
                ),
                ty(
                    Type::OFFSET16,
                    &night,
                    vec![simple(Entry::WEAK, 0, 0x10, 7), None, None],
                ),
                Chunk::Spec(Spec {
                    id: 2,
                    res0: 0,
                    res1: 1,
                    flags: vec![0],
                }),
                Chunk::Type(Type {
                    id: 2,
                    flags: 0,
                    reserved: 0,
                    config: config.clone(),
                    entries: vec![Some(Entry {
                        flags: Entry::COMPLEX,
                        key: 3,
                        value: EntryValue::Complex {
                            parent: 0x01030005,
                            map: vec![(
                                0x01010036,
                                Value {
                                    ty: 0x12,
                                    data: 0xffff_ffff,
                                },
                            )],
                        },
                    })],
                }),
                Chunk::Other(vec![0x06, 0x02, 0x0c, 0, 0x0c, 0, 0, 0, 0, 0, 0, 0]),
            ],
        }],
    }
}

#[test]
fn writes_what_it_reads() {
    for utf8 in [true, false] {
        let t = sample(utf8);
        let bytes = write(&t);
        assert_eq!(read(&bytes).unwrap(), t, "utf8: {utf8}");
        assert_eq!(write(&read(&bytes).unwrap()), bytes);
    }
}

/// Every resources.arsc in a directory, and every one in an .apk there, must write back
/// to the same bytes:
/// APKSCOPE_TABLES=<dir> cargo test --release tables_round_trip -- --ignored --nocapture
#[test]
#[ignore]
fn tables_round_trip() {
    use std::io::Read;
    let dir = std::env::var("APKSCOPE_TABLES").expect("set APKSCOPE_TABLES");
    let mut checked = 0;
    for e in std::fs::read_dir(dir).unwrap() {
        let path = e.unwrap().path();
        let bytes = match path.extension().and_then(|x| x.to_str()) {
            Some("arsc") => std::fs::read(&path).unwrap(),
            Some("apk") => {
                let mut z = zip::ZipArchive::new(std::fs::File::open(&path).unwrap()).unwrap();
                let Ok(mut e) = z.by_name("resources.arsc") else {
                    continue;
                };
                let mut b = vec![];
                e.read_to_end(&mut b).unwrap();
                b
            }
            _ => continue,
        };
        let t = read(&bytes).unwrap_or_else(|e| panic!("{}: {}", path.display(), e.report()));
        assert!(
            write(&t) == bytes,
            "{} writes back differently",
            path.display()
        );
        checked += 1;
    }
    println!("{checked} tables written back unchanged");
}

/// aapt2 / apktool write a character outside the BMP as 4-byte UTF-8; Hangul syllables
/// U+D000..U+D7FF start with the byte 0xED, which once sent such a string down the
/// surrogate-pair path and failed the whole table ("string ... is not UTF-8").
#[test]
fn utf8_strings_with_hangul_and_emoji() {
    let s = "%1$s 님이 수락했어요 😀";
    assert_eq!(read::cesu8(s.as_bytes()), s);
}

/// The older aapt's form: each surrogate half encoded on its own in three bytes, also
/// next to Hangul, and mixed with the 4-byte form in one string.
#[test]
fn cesu8_surrogate_pairs() {
    let mut b = "님 ".as_bytes().to_vec();
    b.extend_from_slice(&[0xed, 0xa0, 0xbd, 0xed, 0xb8, 0x80]); // U+1F600 as two halves
    b.extend_from_slice(" 😀".as_bytes());
    assert_eq!(read::cesu8(&b), "님 😀 😀");
}

/// Bytes that are neither form become U+FFFD instead of an error: one broken string
/// must not make every resource unreadable.
#[test]
fn broken_utf8_strings_read_lossily() {
    assert_eq!(read::cesu8(b"ab\xffcd"), "ab\u{fffd}cd");
    // cut short: the lead byte, then the stray continuation byte
    assert_eq!(read::cesu8(b"ab\xed\x95"), "ab\u{fffd}\u{fffd}");
    assert_eq!(read::cesu8(&[0xed, 0xa0, 0xbd, b'x']), "\u{fffd}x"); // lone high half
}

/// A table whose UTF-8 pool holds a character outside the BMP as plain 4-byte UTF-8
/// (aapt2 / apktool) reads back to the same string.
#[test]
fn reads_pool_with_4_byte_utf8() {
    let mut t = sample(true);
    t.strings.strings[0] = "😀".to_string();
    let mut bytes = write(&t);
    // the writer stores it as two 3-byte surrogate halves: [units 2][bytes 6][6 bytes][0];
    // rewrite them in place as 4-byte UTF-8 (the two spare bytes stay NUL)
    let cesu = [0xed, 0xa0, 0xbd, 0xed, 0xb8, 0x80];
    let at = bytes
        .windows(6)
        .position(|w| w == cesu)
        .expect("pair written");
    assert_eq!(bytes[at - 1], 6);
    bytes[at - 1] = 4;
    bytes[at..at + 6].copy_from_slice(&[0xf0, 0x9f, 0x98, 0x80, 0, 0]);
    let back = read(&bytes).unwrap_or_else(|e| panic!("{}", e.report()));
    assert_eq!(back.strings.strings[0], "😀");
}
