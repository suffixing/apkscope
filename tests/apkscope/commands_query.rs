/// The parallel whole-APK walk writes the same bytes as a plain sequential walk of the
/// same DEX files: two files, one class defined in both (the walk prints both), an inner
/// class with its outer (skipped — printed inside its outer) and one without (printed
/// alone). Drives `decompile_walk` on assembled DEX files directly, so no process-wide
/// state (imports, notes, the inline-decryption DEX set) is touched: the other tests own
/// that.
#[test]
fn whole_apk_decompile_matches_the_sequential_walk() {
    let hello = r#"
.class public Lcom/example/Hello;
.super Ljava/lang/Object;
.source "Hello.java"

.method public constructor <init>()V
    .locals 0
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method

.method public static greet()Ljava/lang/String;
    .locals 1
    const-string v0, "hi"
    return-object v0
.end method
"#;
    let inner = r#"
.class public Lcom/example/Hello$Inner;
.super Ljava/lang/Object;
.source "Hello.java"

.method public constructor <init>()V
    .locals 0
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method
"#;
    let other = r#"
.class public Lcom/example/Other;
.super Ljava/lang/Object;
.source "Other.java"

.method public constructor <init>()V
    .locals 0
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method
"#;
    let lone_inner = r#"
.class public Lcom/example/Solo$NoOuter;
.super Ljava/lang/Object;
.source "Solo.java"

.method public constructor <init>()V
    .locals 0
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V
    return-void
.end method
"#;
    let dex1 = apkscope_core::smali::assemble(&[hello, inner], *b"035").unwrap();
    let dex2 = apkscope_core::smali::assemble(&[other, lone_inner], *b"035").unwrap();
    // 'static, the way `decompile_into` leaks the inflated files
    let raw: &'static [Vec<u8>] = Box::leak(vec![dex1, dex2].into_boxed_slice());
    let dexes: Vec<crate::dex::Dex<'static>> = raw
        .iter()
        .filter_map(|b| crate::dex::Dex::parse(b).ok())
        .collect();

    let mut got = Vec::new();
    super::decompile_walk(&dexes, &mut got);

    // the same walk, one class at a time in DEX and class order
    let mut expected = Vec::new();
    for dx in &dexes {
        let nest = dx.nesting();
        for (c, parent) in nest.parent.iter().enumerate() {
            if parent.is_some() {
                continue; // printed inside its outer class
            }
            match crate::java::class(dx, c) {
                Ok(s) => expected.extend_from_slice(format!("{s}\n").as_bytes()),
                Err(e) => {
                    expected.extend_from_slice(format!("/* class {c} failed: {e} */\n").as_bytes())
                }
            }
        }
    }
    assert_eq!(
        String::from_utf8_lossy(&got),
        String::from_utf8_lossy(&expected),
        "the parallel walk changed the output"
    );
    assert!(got.len() > 100, "the walk wrote nothing worth comparing");
}
