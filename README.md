<p align="center"><img src="assets/logo.svg" alt="apkscope logo" width="112"></p>

<h1 align="center">apkscope</h1>

<p align="center">
  <b>Open any Android app and see what it really does.</b><br>
  What it collects, how it makes money from you, what it exposes. In seconds, as readable Java.
</p>

<p align="center">
  <a href="#get-started"><img src="https://img.shields.io/badge/Get_started-30_seconds-f0883e?style=for-the-badge" alt="Get started"></a>
  <a href="#what-it-found"><img src="https://img.shields.io/badge/Real_findings-5_apps-db2777?style=for-the-badge" alt="Real findings in 5 apps"></a>
  <a href="BENCHMARKS.md"><img src="https://img.shields.io/badge/Benchmarks-10_popular_apps-2ea44f?style=for-the-badge" alt="Benchmarks: 10 popular apps"></a>
  <a href="https://github.com/suffixing/apkscope/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/suffixing/apkscope/ci.yml?branch=main&style=for-the-badge&label=CI" alt="CI"></a>
</p>

<p align="center">
  <a href="#what-it-found">Findings</a> ·
  <a href="#speed">Speed</a> ·
  <a href="#get-started">Install</a> ·
  <a href="#commands">Commands</a> ·
  <a href="#built-for-ai-agents">MCP</a> ·
  <a href="#the-viewer">Viewer</a> ·
  <a href="#honest-limits">Limits</a>
</p>

> **In 10 seconds:** one executable, no Java. Drop in an APK and get a security overview, readable
> Java, every endpoint and who calls it. Use it as a **viewer**, a **CLI**, or an **MCP server** your
> AI agent drives. Opens TikTok **11x faster than JADX with 9x less RAM**, and decompiles a class
> **up to 1.8x faster than rust_ASC**, as typed Java instead of pseudocode.

## What it found

<p align="center"><img src="docs/findings.svg" alt="Findings ranked: 1 Block Blast prices you for advertisers; 2 Block Blast's server can switch on an audit mode; 3 Nextcloud lets any app read your file index; 4 AntennaPod trusts user certificates; 5 Thunderbird ships a debug activity, safe on release; 6 KeePassDX's ECB flag is correct" width="760"></p>

Each one needed the manifest, the resources and the decompiled code read together. A grep for
`http://` finds none of it. Click a finding for the proof: real output, trimmed to the lines that matter.

<details>
<summary><b>1. Block Blast prices you for advertisers</b> · 13 ad networks, and its own model of what you're worth</summary>

<br>

Block Blast! 10.9.3 (Play build), 75,938 classes, scanned in 3.1 s.

**Who gets your data:** AppLovin MAX, AdMob, Meta, Unity, ironSource, Pangle, Liftoff/Vungle, InMobi,
Moloco, Amazon APS, Digital Turbine/Fyber, PubMatic, Bigo. Trackers: AppsFlyer, Firebase, Facebook and
TikTok events, ThinkingData, the studio's own `cn.hsdata`. Permissions: advertising ID and all four
Privacy Sandbox ad APIs.

**Two endpoints aren't from any SDK.** `infer` is a model call: what are this player's ads worth?

```text
$ apkscope search blockblast.xapk urls
q.mb("https://low-ecpm.afafb.com/infer/v1/low_ecpm_cut", appActivity, jSONObject, new c() {
return "https://ecpm.afafb.com/infer/v1/ecpm";

$ apkscope decompile blockblast.xapk me.f          # the code calls it AlgorithmInterCutManager
    m2.mg(jSONObject, "ActUserInfo", ClassE.ma());
    m2.me(jSONObject, "AdHistInfo", jSONArray);
    m2.mg(jSONObject, "UserContext", ClassE.mc(str2, appActivity, z, UUID.randomUUID().toString(), "INTER"));
    m2.mg(jSONObject, "UserInfo", ClassE.md());
```

Those fill in `deviceModel`, `ram`, `disk`, `cpu`, `carrier`, `country`, `ip_country`, `timeZone`,
`install_time`, `cold_start_num` and your past ads with their `revenue`. The answer sets your floor
price, the lowest bid an advertiser must beat to show you an ad:

```text
$ apkscope decompile blockblast.xapk v2.d --method Y        # AlgorithmBy1004, AppLovin MAX
    double d3 = d * d2;     // floor = predicted eCPM x "floor_factor" (remote, default 2.0)
    this.g_c.mi(d3);
        String.format(Locale.locale_US, "算法接口成功更新底价 - FloorPrice: %.2f, ...   // "algorithm API updated the floor price"
```

**Verdict:** legal, and how ad-funded games work. Now you can see it.
</details>

<details>
<summary><b>2. Block Blast's server can switch the game into "audit mode"</b> · found in code the packer hid</summary>

<br>

Block Blast hides its game classes behind a NetEase packer: `org.cocos2dx.javascript.AppActivity` isn't
in the APK. `apkscope dump` let the game unpack itself and pulled 15 DEX out of memory in 25 s, about
3,100 hidden classes. The scripts call Java through `JsCallJava`; its methods show what they ask for:

```text
$ apkscope dump com.block.juggle out/ --attach
$ apkscope decompile out/dex/classes9.dex org.cocos2dx.javascript.pay.o --method w   # SPayManager.serverControl
    if (jSONObject.has("isStatus")) {
        boolean z = k0.ma("1", jSONObject.getString("isStatus"));
        SPStore.mk().y(z);
        JsCallJava.setGameAuditMode(z, "auditMode");      // → window.IPAUtils.respHearingState(1)
```

- **A server switch.** The payment manager's server reply turns `auditMode` on in the game's scripts,
  and the game remembers it. Games use this to act differently while a store reviews them; what
  Block Blast changes is in its encrypted scripts, so we don't claim more.
- **Your phone, on request:** `callNativeGetLeftBattery` (battery %), `callNativeIsInstallOtherApp`
  (is app X installed?), `getDeviceInfoByAdb` (CPU speeds, RAM, storage, screen, model).
- **Revenue per round:** `trackGameEndRevenue` stores revenue data at the end of each game.
- **Bluetooth is benign:** `BleBumpKit` pairs two phones nearby, after asking permission.

Not shown: how it decides your next blocks. That's in the encrypted scripts (see [limits](#honest-limits)).
</details>

<details>
<summary><b>3. Nextcloud lets any app on the phone read and edit your file index</b></summary>

<br>

The file-database provider is exported, and its `<path-permission>` tags name a permission literally
called `"false"`. The only real guard is in code, and it skips `file/`, `dir/` and the root:

```text
$ apkscope decompile nextcloud.apk com.owncloud.android.providers.FileContentProvider
    private boolean isCallerNotAllowed(Uri uri) {
        switch (i) {
            case 4: case 5: case 6: case 7: case 8:     // shares, capabilities, uploads, ...
                str = this.mContext.getPackageManager().getNameForUid(Binder.getCallingUid());
        }
        return false;                                   // file (1), dir (2), root (3): anyone
    }
    public Cursor query(Uri uri, ...) {
        if (i != 1 && i != 2 && i != 3 && isCallerNotAllowed(uri)) {
```

(Case labels folded, comments added.) `insert`, `update` and `delete` use the same check. The table
holds `path`, `path_decrypted`, `file_owner`, `sharees`, `share_by_link`, `metadata_gps`...

**Verdict:** any installed app can read your file names, folders and shares, decrypted names of
end-to-end-encrypted files included, and change or delete rows. [GitHub Security Lab noted it in 2021](https://securitylab.github.com/advisories/GHSL-2021-1007-Nextcloud_Android_app/);
the SQL injection from that report was fixed, the open access is still there in 35.0.1. Read from
code, not run on a device.
</details>

<details>
<summary><b>4. AntennaPod trusts certificates the user installed</b></summary>

<br>

```text
$ apkscope resource antennapod.apk res/xml/network_security_config.xml
    <base-config cleartextTrafficPermitted="true">
        <trust-anchors>
            <certificates src="user" />
            <certificates src="system" />

$ apkscope decompile antennapod.apk de.danoeh.antennapod.net.ssl.CompositeX509TrustManager --method checkServerTrusted
        X509TrustManager x509TrustManager = (X509TrustManager) iterator.next();
        try {
            x509TrustManager.checkServerTrusted(x509CertificateArr, str);
```

**Verdict:** since Android 7 apps ignore user certificates; this one opts back in, so a managed
device or a "VPN" app that installs one can read its HTTPS. The custom TrustManager tries each real
one and throws if none accepts: a deliberate choice, not the trust-everything bug.
</details>

<details>
<summary><b>5. Thunderbird ships a debug activity any app can launch</b> · checked: safe on release</summary>

<br>

`scan` lists Jetpack Compose's `PreviewActivity` as exported. It runs any class named in the intent.

```text
$ apkscope decompile thunderbird.apk androidx.compose.ui.tooling.PreviewActivity --method onCreate
        int i = getApplicationInfo().flags & 2;
        if (i == 0) {
            Log.md(str, "Application is not debuggable. Compose Preview not allowed.");
            finish();
```

**Verdict:** `flags & 2` is `FLAG_DEBUGGABLE`, and release builds aren't. Every scanner flags this;
only the code says it's safe, until someone ships a debuggable build.
</details>

<details>
<summary><b>6. KeePassDX "uses AES in ECB mode"</b> · checked: correct</summary>

<br>

```text
$ apkscope decompile keepassdx.apk com.kunzisoft.encrypt.aes.AESTransformer
            cipher = Cipher.getInstance("AES/ECB/NoPadding");
            key = (Key) new SecretKeySpec(bArr, "AES");
            cipher.init(1, key);
                while (UnsignedKt.ulongCompare(j2, j) < 0) {
```

**Verdict:** the KeePass AES-KDF encrypts one block with itself `rounds` times to slow down password
guessing. ECB on one block is the spec. Knowing which flags to drop is half the job.
</details>

## Speed

<p align="center">
  <img src="docs/bench-open.svg" alt="Open TikTok until fully loaded: apkscope 12.4 s, JADX-GUI 2 min 18 s" width="760">
</p>

| | |
|---|---|
| **11x faster** than JADX to open TikTok, **9x less RAM** | 12.4 s / 997 MB vs 2 min 18 s / 9.4 GB |
| **Up to 1.8x faster** than rust_ASC decompiling one class | faster on 8 of 10 popular apps, level on 2, as Java |
| **1.2-3x faster** decoding the manifest | all 10 apps, with 10-138 MB instead of 26-493 MB |
| **Less memory** than rust_ASC | on 59 of 70 cold queries |
| **2.7x faster** than rust_ASC per agent call | 70 ms vs 191 ms median, over MCP |
| **Typed Java**, not pseudocode | a reviewer, or an agent, can trust it |
| **One tool**: decompiler, xrefs, recon, diff, Frida, unpacking, re-signing, GUI, MCP | instead of five |

Every number comes from a script in [`bench/`](bench). [All results →](BENCHMARKS.md)

**For** security researchers, mobile pentesters, privacy researchers, developers checking what a
library really does, and anyone who hands APKs to an AI agent.

## Get started

**1. Get it:**

Linux (x86_64, aarch64) or macOS — one command, detects your CPU and verifies the checksum:

```bash
curl -fsSL https://raw.githubusercontent.com/suffixing/apkscope/main/scripts/install.sh | sh
# or a pinned version:
curl -fsSL https://raw.githubusercontent.com/suffixing/apkscope/main/scripts/install.sh | sh -s 0.9.1
```

Windows PowerShell:

```powershell
irm https://raw.githubusercontent.com/suffixing/apkscope/main/scripts/install.ps1 | iex
```

Or grab a binary straight from [Releases](https://github.com/suffixing/apkscope/releases):

- `apkscope_windows_x86_64.exe` / `apkscope_windows_aarch64.exe` / `apkscope_linux_x86_64` /
  `apkscope_linux_aarch64` / `apkscope_macos_aarch64` / `apkscope_macos_x86_64` — one binary with
  the viewer, the CLI and the MCP server. On Linux also packaged as `apkscope_<version>_<arch>.deb`
  (Debian/Ubuntu) and `apkscope-<version>-<arch>.AppImage` (any distro); the Linux binaries are
  glibc builds from Ubuntu 24.04, so they need glibc 2.39+.
- `apkscope_linux_musl_x86_64` / `apkscope_linux_musl_aarch64` — the fully static CLI + MCP
  server for servers, containers and musl distros (Alpine); runs on any glibc distro too.
  No viewer: a fully static binary cannot load the desktop's X11/Wayland/GL libraries —
  ask it for the gui and it says exactly that.

To build from source:

```bash
cargo build --release                          # viewer + CLI + MCP server
cargo build --release --no-default-features    # CLI + MCP only (servers)
```

The viewer needs no system GUI libraries at build time: it loads the desktop's X11 or Wayland
stack (and xdg-desktop-portal for file dialogs) at runtime, so the same binary runs on any distro
with a new-enough glibc.

To uninstall, run `scripts/uninstall.sh` (Linux/macOS) or `scripts/uninstall.ps1` (Windows).

**Trying a pull request before it ships:** every PR's CI publishes its builds as workflow
artifacts (see the Checks tab of the PR). To run one next to your real install:

```bash
./scripts/preview-pr.sh 53        # Linux/macOS: installs apkscope-pr-53 side by side
```

```powershell
./scripts/preview-pr.ps1 -Pr 53   # Windows: installs apkscope-pr-53.exe side by side
```

The script verifies the SHA-256 digest GitHub reports for the artifact and never touches your
real `apkscope`. It needs a GitHub login (`gh` logged in, or `GITHUB_TOKEN`) — artifact downloads
are authenticated even on public repos. The preview is unreviewed PR code: the self-updater still
only offers signed-off stable and canary releases. Delete the preview with `rm` /
`Remove-Item` when done.

**2. Give it to your agent:**

```bash
claude mcp add apkscope -- /path/to/apkscope mcp
```

Any MCP client works: `{ "mcpServers": { "apkscope": { "command": "/path/to/apkscope", "args": ["mcp"] } } }`

**3. Or use it directly:** `apkscope gui app.apk`, or any command below.

## Commands

```bash
# recon
apkscope scan      app.apk                                  # flags, exported components, weak crypto, TLS, keys, URLs (--filter TEXT)
apkscope fingerprint app.apk --all --strings                    # SDKs & trackers found (curated + Exodus), versions, --diff old vs new
apkscope info      app.apk                                  # permissions, components, deep links, signature
apkscope search    app.apk urls                             # every endpoint (app code only; --all includes libraries)
apkscope search    app.apk secrets                           # keys & tokens; plus a labelled entropy tier of app constants
apkscope search    app.apk api                              # the app's HTTP API from Retrofit, obfuscated or not
apkscope size      app.apk                                  # where the bytes go: dex, libs per ABI, biggest files, duplicates
apkscope diff      old.apk new.apk --strings                # what changed in this update (--app-only: no SDK churn)
apkscope search    app.apk config                           # what the server can change: defaults, remote config, prefs

# follow the code
apkscope refs      app.apk string X-Goog-Api-Key --java     # who uses it, with the Java line
apkscope decompile app.apk com.example.Api --method login   # one method, as Java
apkscope callers   app.apk com.example.Api login            # every caller (callgraph: the tree)
apkscope access    app.apk com.example.Session token        # who reads / writes a field
apkscope decrypt   app.apk                                  # run string decryptors on their constant args
apkscope consts    app.apk --value 0xB8D0AFDF               # which constant is this number (or: consts app.apk a.b.Codes)
apkscope returns   app.apk uri --impl com.example.IProtocol # every message class and the id its uri() returns
apkscope search    app.apk code token --in com.example.net.*   # search one package (--impl T: subtypes of T)

# go further
apkscope dump      app.apk out/ --attach                    # packed app: save the DEX it unpacked in memory
apkscope il2cpp    game.xapk --uses "https://"              # Unity games: which C# method uses a string
apkscope frida     app.apk com.example.Api login            # ready-to-run hook (args, return, throws)
apkscope frida     --preset http > http.js                  # every OkHttp / HttpURLConnection request and response
apkscope frida-server                                       # which frida-server the device needs; --push FILE starts it
apkscope install   app.xapk                                 # the splits and ABI the device needs (arm64 on x86_64 too)
apkscope rename    app.apk "com.a.b#c()" login              # names and comments, kept across runs
apkscope map       app.apk import mapping.txt                # ProGuard/R8 names, or .jobf/.mapping; export back
apkscope export    app.apk out/                             # Gradle project for Android Studio
apkscope build     app.apk out.apk --string "app_name=My App"   # edit, rebuild, sign (v1 when needed, v2, v3)
apkscope build     app.apk out.apk --ks release.jks --ks-pass env:KS_PASS   # sign with your JKS / PKCS#12 keystore

# patch the code
apkscope smali     app.apk com.example.Api > Api.smali          # one class as editable Smali
apkscope build     app.apk out.apk --smali Api.smali            # assemble it back in, rebuild, sign
apkscope smali     app.apk --out-dir app/                       # every class: app/smali/, app/smali_classes2/...
apkscope build     app.apk out.apk --smali app/                 # only the classes you changed go back in
apkscope patch     bundle.xml app.apk out.apk                   # an XML patch bundle: docs/patch-bundles.md
apkscope verify    out.apk                                      # v1 (JAR), v2 and v3 signatures

# edit the resources
apkscope res       app.apk app/                                 # manifest and res/ as editable files
apkscope build     app.apk out.apk --res app/                   # put back what changed, rebuild, sign

# build a whole bundle (its base split edited, every other split kept, all re-signed)
apkscope build     app.xapk out.xapk --string "app_name=My App"  # .apks / .apkm too
```

`apkscope res` writes `AndroidManifest.xml` and `res/` as apktool lays them out: values as
`res/values*/*.xml` with a `public.xml` that keeps every resource's ID, layouts, drawables and other
XML as text, everything else as it is. `build --res` puts back only the files that changed, so
whatever you don't touch stays exactly as it was: a string or a layout attribute you change, a value
you add (with the ID `public.xml` gives it, or the next free one), a value or a whole `values-xx/`
directory you delete. New files under `res/` add their resources, with XML compiled as aapt2 would
(a layout can use a string added with it), and files you delete are removed. A new directory gets
the configuration aapt2 would give it for the app's `minSdkVersion`. Images aren't processed, so a
new `.9.png` must already be compiled, as one taken from another APK is. Renaming resources isn't
supported yet. `--res` also takes a folder from apktool or APKEditor; from those, changed and new
files are applied and nothing is removed.

`--json`, `--limit N`, `--offset N` work everywhere; `-q` keeps progress lines off stderr. Takes `.apk`, `.jar` (Android framework JARs), `.apks`, `.xapk`, `.apkm`, `.dex`.
`apkscope --help` lists everything with recipes, `apkscope <command> --help` has examples, and
[docs/agents.md](docs/agents.md) maps questions to commands for AI agents and scripts.

<details>
<summary><b>How decrypt and dump work</b></summary>

<br>

- **`decrypt`** runs the app's own decryptor in a sandboxed Dalvik interpreter (no I/O, no reflection,
  step-limited) and shows the result inline: `a.b("x#9!") /* = "https://api.example.com" */`.
- **`dump`** lets the app unpack itself under Frida, then pulls every DEX out of its memory, skipping
  the ones already on disk. It also hooks native `evalString` to save scripts after the engine
  decrypted them. Needs a rooted device with frida-server.
</details>

## Java you can actually read

<table><tr><th>rust_ASC</th><th>apkscope</th></tr><tr><td>

```java
Throwable v3_5 = ((java.net.HttpURLConnection)
    ((com.google.android.datatransport.cct
      .CctTransportBackend$HttpRequest) p17)
    .a.openConnection());
v3_5.setDoOutput(1);
v3_5.setInstanceFollowRedirects(0);
java.io.InputStreamReader v5_4 = new Object[1];
```

</td><td>

```java
HttpURLConnection httpURLConnection =
    (HttpURLConnection) httpRequest.a.openConnection();

httpURLConnection.setDoOutput(true);
httpURLConnection.setInstanceFollowRedirects(false);
Object[] objArr2 = new Object[1];
```

</td></tr></table>

Loops, `switch`, `try`/`catch`/`finally`, lambdas, enums, typed names and deobfuscation
(`a.b` → `pkg_a.RunnableB`). Faster than rust_ASC per class on 8 of 10 popular apps, level on the
other 2. Uncertain methods get a
`/* WARNING */` header; failures fall back to Smali, never silently.

## Built for AI agents

| MCP tool | What the agent gets |
|---|---|
| `find_refs` | who uses a string, type, method or field, or implements an interface; with Java lines |
| `decompile` | Java or Smali of several classes, or one method |
| `search` | code, strings, usages, classes, resources, URLs, HTTP calls, secrets, Retrofit API, config; assets and Hermes (React Native) bundles too |
| `apk_info` / `get_manifest` / `diff_apks` | permissions, components, deep links, risky flags, what changed |
| `list_classes` / `list_methods` / `list_strings` | with prefix, filter and app-only |
| `get_resource` / `export_project` / `verify_signature` | resources, Gradle export, signatures |
| `frida_start` / `frida_hook` / `frida_events` / `frida_script` | live Frida: hook by name or the `http` preset, read calls, args, returns, traffic |
| `frida_setup` / `install_apk` | which frida-server the device needs (and push one you downloaded); install a bundle with the right splits and ABI |
| `callers` / `call_graph` / `field_access` | who calls a method, the callee tree, where a field is read / written |
| `decrypt_strings` / `scan` | recovered string-decryptor plaintext; one-shot URL + secret + HTTP scan |
| `fingerprint` | known SDKs / frameworks / trackers with evidence, confidence and version pins; diff two builds |
| `rename` / `comment` / `mapping` | name classes and members, comment them, import / export JADX, Enigma, ProGuard names |
| `get_smali` / `decode_resources` / `build_apk` | edit smali, the manifest and resources, then rebuild and sign |
| `patch_apk` | apply an XML patch bundle (`docs/patch-bundles.md`) to an APK |
| `il2cpp` / `flutter` / `disassemble` | Unity C# methods with addresses, Flutter's Dart API, raw bytecode |
| `frida_hook_script` / `dump_app` | a standalone hook script; DEX and scripts a packed app unpacks at runtime |
| `consts` / `returns` / `size` | constants by class or value, constant-returning methods (message ids), where the size goes |

Every CLI command is also an MCP tool and a menu item in the viewer.

Replies page with `limit` / `offset` and cap at 60k characters; `app_only` hides androidx, Play
services and ad SDKs. 39 agent calls on TikTok: **3.94 s** vs rust_ASC's **6.54 s**.

Ask *"Can this app's HTTPS traffic be intercepted?"* and the agent finds finding 4 on its own, in
under half a second of tool time.

## The viewer

<p align="center"><img src="docs/viewer-overview.png" alt="apkscope viewer showing AntennaPod's security overview" width="760"></p>

Double-click `apkscope.exe` (or run the Linux binary / .deb / AppImage) and drop in an APK. Security overview first, then your app's code apart
from the libraries. **Click** a name to mark it, **Ctrl+click** to jump to it, **right-click** for
callers, call graph, field access, Frida hook, Smali, rename. Results jump to the exact line.
**Edit smali** on a class to patch its code, then **Build & sign** with undo.

## As a library

The editing half is its own crate, `apkscope-core` (in `core/`), for tools that patch APKs
themselves: the DEX reader and writer, the Smali round trip, resources, rebuild and signing, without
the decompiler, the command line or the viewer.

```toml
apkscope-core = { git = "https://github.com/suffixing/apkscope" }
```

```rust
use apkscope_core::{apksign, rebuild, smali};

let class = smali::export_class("app.apk", "com.example.Api")?;
let mut edits = rebuild::Edits::new();
smali::inject("app.apk", &[class.replace("const/4 v0, 0x0", "const/4 v0, 0x1")], &mut edits)?;
let key = apksign::load("key.pk8".as_ref(), "cert.crt".as_ref())?;
let mut out = std::fs::File::options().read(true).write(true).create(true).open("out.apk")?;
rebuild::rebuild("app.apk", &edits, std::io::BufWriter::new(&mut out))?;
apksign::sign(&mut out, &key)?;                            // signed where it is
```

The same works on an APK that is already in memory, or anything else that reads and seeks:
`apk::Apk::new(reader)` opens it once, `smali::export_class_from` and `smali::inject_into` work on
the open APK, and `rebuild::rebuild_from` takes the reader.

```rust
use apkscope_core::{apk::Apk, rebuild, smali};
use std::io::Cursor;

let mut apk = Apk::new(Cursor::new(&bytes))?;
let class = smali::export_class_from(&mut apk, "com.example.Api")?;
let mut edits = rebuild::Edits::new();
smali::inject_into(&mut apk, &[class.replace("const/4 v0, 0x0", "const/4 v0, 0x1")], &mut edits)?;
let mut unsigned = Vec::new();
rebuild::rebuild_from(Cursor::new(&bytes), &edits, &mut unsigned)?;
```

An open APK is also where its edits are kept. Opening one reads the list of its entries; a file,
the DEX files and the resource table are read when an edit asks for them, and `rebuild` writes
again only what changed, into anything that writes: the rest goes from the old file to the new
as it is read, so the APK is never whole in memory. A value is set in the resource table, a file is read and put as
`apkscope res` lays it out (binary XML as text), and classes are edited through `classes()`:

```rust
use apkscope_core::{apk::Apk, values::Body};

let mut apk = Apk::new(std::fs::File::open("app.apk")?)?;
apk.set_value("bool", "dark_mode", "", Body::Text("true"))?;   // one value, in the table
let layout = String::from_utf8(apk.file("res/layout/main.xml")?.unwrap())?;
apk.put("res/layout/main.xml", layout.replace("Old", "New").into_bytes())?;
apk.remove("assets/unused.bin")?;
apk.classes()?.set_text(&smali)?;                              // a class, from its Smali
apk.rebuild(std::fs::File::create("out.apk")?)?;               // unsigned: apksign::sign signs it
```

A whole tree of resources, as `apkscope res` writes it, goes back the same way:

```rust
use apkscope_core::{apk::Apk, rebuild, resources};

let mut apk = Apk::new(std::fs::File::open("app.apk")?)?;
let mut files = resources::decode(&mut apk)?;     // "res/values/strings.xml" -> bytes, ...
let strings = String::from_utf8(files["res/values/strings.xml"].clone())?;
files.insert("res/values/strings.xml".into(), strings.replace(">Old<", ">New<").into_bytes());
let edits = resources::edits(&mut apk, &files, false)?;  // only resources.arsc changes
rebuild::rebuild("app.apk", &edits, std::fs::File::create("out.apk")?)?;
```

Underneath are `table` (`resources.arsc` as a model you can change: `find`, `set`, `add`, `remove`),
`values` (values XML into a table), and `xml` (binary XML as a model, and edited text back into it).
Each writes back what it read byte for byte.

Nothing is signed unless you call `sign`. Fallible functions return `apkscope_core::Error`, a `thiserror` enum: `Io`, `Zip`, `Key` and `Rsa` keep the underlying error as their `source()`; `In` says which file or entry an error is in; `ClassNotFound` and `EntryNotFound` name what's missing; `Smali` has the line; and `Dex`, `Assemble`, `Resources`, `Xml` and `Signature` describe what is wrong with that kind of input. `Error::report()` joins a message with its causes, which is what the command prints.

## Honest limits

- Some complex methods still use `goto` labels (marked `WARNING`).
- Cold one-shot queries: rust_ASC is still quicker at string xrefs (0.78-0.97x, 5-40 ms) and a
  little quicker on most ~50 ms listings. In agent sessions apkscope is faster.
- Huge apps take about 1 GB in the viewer; the first full-code search takes a minute, then it's cached.
- The viewer is tested on Windows and Linux (Ubuntu, including WSLg).
- `apkscope_windows_aarch64.exe` is built natively on a Windows 11 ARM runner; the x86_64 exe
  is the one the CI tests run on. Windows on ARM runs either binary.
- The static musl binary (`apkscope_linux_musl_*`) has no viewer, and cannot have one: a fully
  static binary cannot dlopen() the desktop's X11/Wayland/GL libraries. Use the glibc binary
  or the .deb/AppImage packages for the window.
- Scans are heuristics and findings are leads, not verdicts (see finding 6).
- `decrypt` only runs decryptors that compute from constants.
- `dump` needs a rooted device. Some protectors crash when Frida spawns the app: start it normally
  and use `--attach`. Script capture needs an engine that exports `evalString`, and isn't verified on
  a real game yet (an x86 emulator can't hook ARM-only engines).
- `il2cpp` reads arm64 builds and was checked on metadata v39 (Unity 6); older versions may misparse.
- The `http` Frida preset hooks OkHttp 3/4 by its public class names and the platform's
  HttpURLConnection; an OkHttp renamed by R8, Cronet or a native HTTP stack are not seen (the
  preset logs what it hooked). It is checked for syntax, not yet on a device. `frida-server` names
  the file to fetch and pushes a file you give it; apkscope downloads nothing.
- `install` picks the splits and ABI and reports what the package manager chose; it does not fix a
  device whose ARM translation is broken (an arm64-only app on an x86_64 image without
  `libndk_translation` cannot run, and `install` says so). Not yet run against a device in tests.
- Callers, call graphs and Frida hooks see direct calls only, not reflection, JNI or dynamic code.
- `build` signs v2 + v3, plus v1 (JAR, SHA-256) when the app's `minSdkVersion` is below 24. The v1
  files go at the end of the zip, so Java's streaming `JarInputStream` reports them missing;
  `jarsigner -verify` and Android's verifier (which read the central directory) accept them. Not
  yet installed on an Android 5-6 device. Keystores: RSA keys in JKS or PKCS#12 (not JCEKS, not EC).
- `build` on a split bundle (`.xapk` / `.apks` / `.apkm`) rebuilds it whole — every APK re-signed —
  but the bundle's `manifest.json` is copied unchanged: after a `--manifest` edit to the package or
  `versionCode` it is stale, and the splits' own manifests still say the old values. Building
  `bundle.xapk` to a plain `.apk` name is refused (it used to write the base split alone), so
  scripts and MCP callers that did that now get an error.
- Assets: text files and a Hermes bundle's string table are searched; Hermes bytecode itself is not
  disassembled, and archives inside assets (Firefox's `omni.ja`) are not opened. The Hermes reader
  is checked on bundles built for its tests, not yet on a real React Native app.
- `smali --out-dir` wrote WhatsApp's 28,585 classes in 67 s and Zestle's 11,549 in 14 s on Windows,
  where nearly all the time is the file system creating files (reading them all back for
  `build --smali DIR` took under 4 s). Smali written by baksmali / apktool is not checked as input.
- `verify` checks v1 as Android 5-6 do (each entry's digest, the manifest, the RSA signature of the
  `.SF`); a DSA or EC v1 signature gets its digests checked, not the signature itself, and v2/v3
  only RSA with SHA-256. Run on 12 real APKs: 10 v1 signatures verified, WhatsApp's DSA one had
  its digests checked, YouTube has none; changed, added and removed entries are caught. Not yet
  compared line by line with apksigner.
- `--res` with an apktool or APKEditor folder was checked on folders laid out like theirs, not on
  their own output; Retrofit's parameter names in obfuscated apps are mapped for standard Retrofit
  (forks like TikTok's show endpoints with unnamed parameters).

## Written from scratch

DEX parser, decompiler, deobfuscator, resource decoder, search index, APK signer, MCP server and
viewer: all Rust, from zero. Not a JADX fork, not a wrapper.

The one borrowed dataset: the `fingerprint --all` tracker list is the
[Exodus Privacy](https://exodus-privacy.eu.org) export, (c) Exodus Privacy contributors,
[ODbL 1.0](https://opendatacommons.org/licenses/odbl/1-0/) — `scripts/exodus_import.py`
regenerates it offline into the tree, and it never runs unless asked for.

## Contributors

- [Ahmad](https://github.com/suffixing): author and maintainer
- [Inam Ul Haq Shah](https://github.com/cyberphantom52): the `apkscope-core` library, resource decoding and
  rebuilding, the resource table and binary XML editors, Smali round-trip fixes
- [AL Zami Rohan](https://github.com/RohanDaCoder): the clap CLI, self-upgrade, Linux/macOS/ARM64 releases,
  the search scopes (api, config, first-party ranking), the secrets tier, the constants diff, ProGuard mappings

Contributions are welcome under the same license.

Wrong output? Open an issue with the class name and what JADX shows. [Apache 2.0](LICENSE);
"apkscope" and its logo are trademarks of Ahmad, see [NOTICE](NOTICE).
`src/data/android_public.txt` comes from AOSP (Apache 2.0).
