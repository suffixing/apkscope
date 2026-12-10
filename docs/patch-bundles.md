# Patch bundles

One XML file that patches an APK: it names the app it is for, and the patches it holds.
`apkscope patch` checks the app, applies the chosen patches, rebuilds and signs — no apktool,
smali.jar or apksigner needed.

```
apkscope patch tweaks.xml app.apk out.apk
apkscope patch tweaks.xml app.apk out.apk --only "Debug mode" --ks my.jks --ks-pass pass:x
apkscope patch tweaks.xml app.xapk out.apk
apkscope patch tweaks.xml --list
```

The same bundle works over MCP (`patch_apk`), from scripts and in the viewer (Tools → Apply a
patch bundle).

Each edit says what it means — stub this method, swap this text, set this string — and is
applied to the class's own smali text, which apkscope re-assembles and checks: no raw DEX
bytes, and a pattern that does not match is an error, not a silently unpatched method.

## Sharing a bundle

The point of a bundle is that it travels: write one, send it, and whoever gets it runs the
same one command on the APK they downloaded, `.apk` or an `.xapk` / `.apks` / `.apkm` split
bundle (whose base split is what is patched), and gets a patched, signed APK out. Nothing
else is needed: not a signing key (apkscope's debug key signs by default), not the smali,
not a build of this source tree.

The output of a container is the patched base split alone: it installs on its own, but what
the other splits carried — other ABIs' native libraries, extra densities — is not in it. For
an app whose base split needs a config split, hand over the one-file APK instead.

## The format

```xml
<?xml version="1.0" encoding="utf-8"?>
<bundle name="Beta channel" author="rohan" version="3" description="what it does">
  <target package="com.example.app" versionName="2.1" minVersionCode="21" maxVersionCode="29"/>
  <patch name="Debug mode" description="the debug flag on">
    <return class="com.example.app.Debug" method="enabled" sig="()Z" value="true"/>
  </patch>
  <patch name="Beta logs">
    <replace class="com.example.app.Reporter" method="log"
             from="const-string v0, &quot;release&quot;"
             to="const-string v0, &quot;beta&quot;"/>
    <replace class="com.example.app.Reporter" method="log"
             from="const/4 v1, 0x1&#10;return-void" to="const/4 v1, 0x0&#10;return-void"/>
  </patch>
  <patch name="App label">
    <string name="app_name">Example beta</string>
  </patch>
</bundle>
```

Everything about the format:

- **`<bundle>`** — `name`, `author`, `version`, `description`, all optional. Must be the root.
- **`<target>`** — what the bundle is for: `package` (required), and any of `versionName`,
  `minVersionCode`, `maxVersionCode`. Every part given must match the APK's manifest; a
  missing part of the manifest fails the check too. Omit `<target>` to patch any APK.
- **`<patch name=...>`** — a named group of ops, the checkbox. `description` optional; names
  are unique (two of one name is an error). Its ops run in file order.
- **`<return class method [sig] [value]/>`** — replace the method's whole body with a stub
  that returns a constant. `class` is a Java name or a descriptor (`com.example.app.Debug`
  or `Lcom/example/app/Debug;`), `sig` is the exact `name(params)ret`; without `sig` every
  method of that name is stubbed, overloads included. `value` is typed by the method's own
  return type: `true` / `false` for `Z`, a number or `0x` hex for `B` `S` `C` `I` `J` (a
  decimal or hex-bits float for `F` `D`), `null` for references; absent means the type's zero.
  A value the type cannot hold is an error, and so is a constructor (`<init>`): its stub
  drops the `super()` call and Android refuses the class — `<replace>` inside it instead.
  `abstract` and `native` methods have no body to edit and are errors too.
- **`<replace class method [sig] from to [once]/>`** — swap `from` for `to` in the bodies of
  the matching methods, every occurrence or only the first in each method (`once="yes"`).
  `from` and `to` are text as it appears in the class's smali, and the XML's own indentation
  does not count (each line is trimmed). A `from` of **one line** matches within a line of the
  smali, one instruction per line. A `from` of **several lines** — write newlines in the
  attribute, or `&#10;` — names whole consecutive lines exactly, the block
  `apkscope smali` prints, and `to`'s lines replace that block whole: as many or few as the
  new code needs, an empty `to` deleting the block. A one-line `from` cannot take a
  several-line `to` (where would the rest of the line go?); a several-line `to` replaces a
  several-line `from`. A `from` no method has is an error.
- **`<string name [config]>text</string>`** — set one string resource, like
  `build --string name[@config]=value`. The text is the element's content.

Class and method names in a bundle are the names in that smali text — the real ones in the
DEX. The query commands (`methods`, `returns`, `decompile`) and the viewer show deobfuscated
names for methods R8 renamed, which differ: check the spelling with `apkscope smali` first.

XML entities (`&quot;`, `&amp;`, `&#10;` for a newline) work in attribute values and text.
Unknown elements and attributes are errors that name their line, not no-ops — a typo'd bundle
is refused, not half applied.

The whole bundle is applied before anything is written: a class that is not there, or a
`from` that no method has, fails with nothing written.

## Honest limits

- No raw DEX hex patterns: smali text is the edit surface, so a bundle is tied to a class's
  code shape but not to its exact bytes.
- No new classes or fields: `<replace>` and `<return>` edit methods that exist. A whole new
  class is what `apkscope smali` + `build --smali` are for.
- No `<manifest>` or `<entry>` ops yet — they wrap what `build --manifest` / `--put` /
  `--delete` already do, and can be a small follow-up.
- `<target>` `versionName` / `versionCode` are exact matches on what the manifest says; a
  bundle cannot follow an app across versions by itself, and how bundles drift across many
  versions of one app is not checked.
- Installing a patched split bundle (`.xapk` / `.apkm`) on a real device is not checked; the
  output is the patched base split alone.
- The viewer applies a bundle but shows no dry-run "what would change" report yet — Apply
  prints the same report the CLI does.

Examples: `assets/demo.xml` exercises every op.
