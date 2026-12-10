use super::*;

/// The demo bundle: one of every element and attribute the format has.
const BUNDLE: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<bundle name="Demo tweaks" author="rohan" version="3" description="the demo bundle">
  <target package="com.example.app" versionName="2.1" minVersionCode="21" maxVersionCode="29"/>
  <patch name="Debug mode" description="the debug flag on">
    <return class="com.example.app.Debug" method="enabled" sig="()Z" value="true"/>
    <return class="com.example.app.Config" method="level"/>
  </patch>
  <patch name="Beta logs">
    <replace class="com.example.app.Reporter" method="log" from="const-string v0, &quot;release&quot;" to="const-string v0, &quot;beta&quot;"/>
    <replace class="com.example.app.Reporter" method="channel" from="sget" to="sput" once="yes"/>
  </patch>
  <patch name="Strings">
    <string name="app_name" config="night">Beta</string>
    <string name="channel">beta</string>
  </patch>
</bundle>"#;

#[test]
fn parses_every_op() {
    let b = parse(BUNDLE).unwrap();
    assert_eq!(b.name.as_deref(), Some("Demo tweaks"));
    assert_eq!(b.author.as_deref(), Some("rohan"));
    assert_eq!(b.version.as_deref(), Some("3"));
    assert_eq!(b.description.as_deref(), Some("the demo bundle"));
    let t = b.target.as_ref().unwrap();
    assert_eq!(t.package, "com.example.app");
    assert_eq!(t.version_name.as_deref(), Some("2.1"));
    assert_eq!(t.min_version_code, Some(21));
    assert_eq!(t.max_version_code, Some(29));
    assert_eq!(b.patches.len(), 3);
    assert_eq!(b.patches[0].name, "Debug mode");
    assert_eq!(
        b.patches[0].description.as_deref(),
        Some("the debug flag on")
    );
    assert_eq!(b.patches[0].ops.len(), 2);
    match &b.patches[0].ops[0] {
        Op::Return {
            class,
            method,
            sig,
            value,
            ..
        } => {
            assert_eq!(class, "com.example.app.Debug");
            assert_eq!(method, "enabled");
            assert_eq!(sig.as_deref(), Some("()Z"));
            assert_eq!(value.as_deref(), Some("true"));
        }
        _ => panic!("not a return"),
    }
    match &b.patches[0].ops[1] {
        Op::Return { value, sig, .. } => {
            assert!(value.is_none());
            assert!(sig.is_none());
        }
        _ => panic!("not a return"),
    }
    match &b.patches[1].ops[0] {
        Op::Replace {
            class,
            from,
            to,
            once,
            ..
        } => {
            assert_eq!(class, "com.example.app.Reporter");
            assert_eq!(from, "const-string v0, \"release\"");
            assert_eq!(to, "const-string v0, \"beta\"");
            assert!(!once);
        }
        _ => panic!("not a replace"),
    }
    match &b.patches[1].ops[1] {
        Op::Replace { once, .. } => assert!(once),
        _ => panic!("not a replace"),
    }
    match &b.patches[2].ops[0] {
        Op::Str {
            name,
            config,
            value,
        } => {
            assert_eq!(name, "app_name");
            assert_eq!(config.as_deref(), Some("night"));
            assert_eq!(value, "Beta");
        }
        _ => panic!("not a string"),
    }
    match &b.patches[2].ops[1] {
        Op::Str { name, value, .. } => {
            assert_eq!(name, "channel");
            assert_eq!(value, "beta");
        }
        _ => panic!("not a string"),
    }
}

#[test]
fn refuses_a_wrong_element() {
    assert_eq!(
        parse("<bundle><target package=\"a\"/><wat/></bundle>").unwrap_err(),
        "line 1: <bundle> has no <wat> inside"
    );
    assert_eq!(
        parse("<bundle><patch name=\"x\"><wat/></patch></bundle>").unwrap_err(),
        "line 1: <patch> has no <wat> inside"
    );
    assert_eq!(
        parse("<wat/>").unwrap_err(),
        "line 1: the root element is <bundle>, not <wat>"
    );
}

#[test]
fn refuses_an_unknown_attribute() {
    assert_eq!(
        parse("<bundle name=\"x\" wat=\"1\"/>").unwrap_err(),
        "line 1: <bundle> has no attribute wat"
    );
    assert_eq!(
        parse("<bundle><target package=\"a\" versionCode=\"1\"/></bundle>").unwrap_err(),
        "line 1: <target> has no attribute versionCode"
    );
}

#[test]
fn refuses_a_missing_attribute() {
    assert_eq!(
        parse("<bundle><target/></bundle>").unwrap_err(),
        "line 1: <target> needs package=..."
    );
    assert_eq!(
        parse("<bundle><patch><return class=\"a\" method=\"b\"/></patch></bundle>").unwrap_err(),
        "line 1: <patch> needs name=..."
    );
}

#[test]
fn refuses_two_patches_of_one_name() {
    let err =
        parse("<bundle><patch name=\"x\"/><patch name=\"x\" description=\"also x\"/></bundle>")
            .unwrap_err();
    assert_eq!(err, "line 1: two patches named \"x\"");
}

/// An attribute written twice is a typo: the XML is refused, not quietly read as whichever
/// of the two values comes first.
#[test]
fn refuses_an_attribute_written_twice() {
    assert_eq!(
        parse("<bundle name=\"a\" name=\"b\"/>").unwrap_err(),
        "line 1: <bundle> has attribute name twice"
    );
    assert_eq!(
        parse("<bundle><target package=\"a\" package=\"b\"/></bundle>").unwrap_err(),
        "line 1: <target> has attribute package twice"
    );
}
