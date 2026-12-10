//! Android resources as text: a [`Table`]'s values as `res/values*/*.xml`, and binary XML
//! (AXML) documents. Format: frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h

use crate::Result;
use crate::table::{Chunk, EntryValue, Package, Span, StringPool, Table, Value, config};
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;

type R<T> = Result<T>;

/// Android's public framework resources (`0x01010054` -> attr `windowBackground`), from AOSP.
pub(crate) fn framework(id: u32) -> Option<(&'static str, &'static str)> {
    static TABLE: std::sync::OnceLock<HashMap<u32, (&'static str, &'static str)>> =
        std::sync::OnceLock::new();
    TABLE
        .get_or_init(|| {
            include_str!("data/android_public.txt")
                .lines()
                .filter(|l| !l.starts_with('#'))
                .filter_map(|l| {
                    let mut p = l.split(' ');
                    Some((
                        u32::from_str_radix(p.next()?, 16).ok()?,
                        (p.next()?, p.next()?),
                    ))
                })
                .collect()
        })
        .get(&id)
        .copied()
}

/// The reverse: (`attr`, `windowBackground`) -> `0x01010054`.
pub fn framework_id(ty: &str, name: &str) -> Option<u32> {
    static TABLE: std::sync::OnceLock<HashMap<(&'static str, &'static str), u32>> =
        std::sync::OnceLock::new();
    TABLE
        .get_or_init(|| {
            include_str!("data/android_public.txt")
                .lines()
                .filter(|l| !l.starts_with('#'))
                .filter_map(|l| {
                    let mut p = l.split(' ');
                    let id = u32::from_str_radix(p.next()?, 16).ok()?;
                    Some(((p.next()?, p.next()?), id))
                })
                .collect()
        })
        .get(&(ty, name))
        .copied()
}

/// A package's resources by ID: type and name. An obfuscated table can give several resources
/// of a type one name; each of those is named after its ID too (`name_0x7f030001`), so that
/// every name says which resource it is.
pub fn resource_names(p: &Package) -> BTreeMap<u32, (String, String)> {
    let mut names = BTreeMap::new();
    for c in &p.chunks {
        let Chunk::Type(ty) = c else { continue };
        for (i, e) in ty.entries.iter().enumerate() {
            let Some(e) = e else { continue };
            let id = p.id << 24 | (ty.id as u32) << 16 | i as u32;
            names.entry(id).or_insert_with(|| {
                let tn = p
                    .type_name(ty.id)
                    .map_or_else(|| format!("type{}", ty.id), str::to_owned);
                let kn = p
                    .keys
                    .strings
                    .get(e.key as usize)
                    .cloned()
                    .unwrap_or_else(|| format!("res_{id:08x}"));
                (tn, kn)
            });
        }
    }
    let mut count: HashMap<(&str, &str), usize> = HashMap::new();
    for (t, n) in names.values() {
        *count.entry((t, n)).or_default() += 1;
    }
    let shared: Vec<u32> = names
        .iter()
        .filter(|(_, (t, n))| count[&(t.as_str(), n.as_str())] > 1)
        .map(|(id, _)| *id)
        .collect();
    for id in shared {
        let (_, n) = names.get_mut(&id).expect("listed above");
        *n = format!("{n}_0x{id:08x}");
    }
    names
}

/// Resource id -> `type/name`.
pub struct Names {
    map: HashMap<u32, (String, String)>,
    /// The package whose resources a reference names without a package.
    pub(crate) app: u32,
}

impl Names {
    /// The names of every package's resources.
    pub fn new(t: &Table) -> Names {
        let mut map = HashMap::new();
        for p in &t.packages {
            for (id, name) in resource_names(p) {
                map.entry(id).or_insert(name);
            }
        }
        Names {
            map,
            app: t.app().map_or(0x7f, |p| p.id),
        }
    }

    /// `@string/app_name`, or a hex id for framework / unknown resources
    pub fn reference(&self, id: u32, sigil: char) -> String {
        match self.map.get(&id) {
            // an app's table can carry the framework's package too
            Some((t, n)) if id >> 24 == 0x01 && self.app != 0x01 => {
                format!("{sigil}android:{t}/{n}")
            }
            Some((t, n)) => format!("{sigil}{t}/{n}"),
            None if id >> 24 == 0x01 => match framework(id) {
                Some((t, n)) => format!("{sigil}android:{t}/{n}"),
                // non-public or newer than the bundled table
                None => format!("{sigil}android:0x{id:08x}"),
            },
            None if id == 0 => "@null".into(),
            None => format!("{sigil}0x{id:08x}"),
        }
    }

    /// `type/name` -> id, for the app's own resources.
    pub fn id_of(&self, ty: &str, name: &str) -> Option<u32> {
        self.map
            .iter()
            .find(|(_, v)| v.0 == ty && v.1 == name)
            .map(|(k, _)| *k)
    }

    /// Every resource named: ID, type, name.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (u32, &str, &str)> {
        self.map
            .iter()
            .map(|(id, (t, n))| (*id, t.as_str(), n.as_str()))
    }

    pub fn name(&self, id: u32) -> Option<&str> {
        self.map
            .get(&id)
            .map(|x| x.1.as_str())
            .or_else(|| framework(id).map(|x| x.1))
    }
}

/// A dimension or fraction as stored: a 24-bit mantissa in one of four fixed-point radixes,
/// and a unit. This is aapt2's encoding (`ResTable::stringToFloat`), so the same text gives the
/// same bits: the radix is the most precise one the value fits.
pub(crate) fn float_to_complex(f: f32, unit: u32) -> u32 {
    let neg = f < 0.0;
    let bits = (f.abs() * (1u32 << 23) as f32) as f64 + 0.5;
    let bits = bits as u64;
    let (radix, shift) = if bits & 0x7f_ffff == 0 {
        (0, 23)
    } else if bits & 0xffff_ffff_ff80_0000 == 0 {
        (3, 0)
    } else if bits & 0xffff_ffff_8000_0000 == 0 {
        (2, 8)
    } else if bits & 0xffff_ff80_0000_0000 == 0 {
        (1, 16)
    } else {
        (0, 23)
    };
    let mut mantissa = ((bits >> shift) & 0xff_ffff) as u32;
    if neg {
        mantissa = mantissa.wrapping_neg() & 0xff_ffff;
    }
    mantissa << 8 | radix << 4 | unit
}

/// The value of a dimension or fraction.
fn complex_value(data: u32) -> f64 {
    const SHIFT: [u32; 4] = [0, 7, 15, 23];
    let mantissa = (data as i32 >> 8) as f64;
    mantissa / (1u32 << SHIFT[((data >> 4) & 3) as usize]) as f64
}

/// A dimension or fraction as text: the shortest number that encodes back to `data`.
/// `scale` is what the number is multiplied by when it is stored, 1/100 for a percentage.
fn complex(data: u32, units: &[&str], scale: f32) -> String {
    let unit = units.get((data & 0xf) as usize).copied().unwrap_or("");
    let v = complex_value(data) / scale as f64;
    let shortest = (0..=10).find_map(|digits| {
        let s = trim_number(format!("{v:.digits$}"));
        let f: f32 = s.parse().ok()?;
        (float_to_complex(f * scale, data & 0xf) == data).then_some(s)
    });
    format!("{}{unit}", shortest.unwrap_or_else(|| v.to_string()))
}

fn trim_number(s: String) -> String {
    if !s.contains('.') {
        return s;
    }
    let t = s.trim_end_matches('0').trim_end_matches('.');
    match t {
        "" | "-" | "-0" => "0".into(),
        t => t.into(),
    }
}

/// The units of a dimension and a fraction, by their code.
pub(crate) const DIMENSION_UNITS: [&str; 6] = ["px", "dp", "sp", "pt", "in", "mm"];
pub(crate) const FRACTION_UNITS: [&str; 2] = ["%", "%p"];

/// Text form of a typed value as it would appear in resource XML.
pub fn format_value(v: Value, strings: &[String], names: &Names) -> String {
    let Value { ty, data } = v;
    match ty {
        0x00 => {
            if data == 1 {
                "@empty".into()
            } else {
                "@null".into()
            }
        }
        0x01 | 0x07 => names.reference(data, '@'),
        0x02 | 0x08 => names.reference(data, '?'),
        0x03 => strings.get(data as usize).cloned().unwrap_or_default(),
        // the shortest text that reads back as the same float, with a point so that it reads
        // back as a float: `1.0`, `-0.0`, `1.5e-6`
        0x04 => format!("{:?}", f32::from_bits(data)),
        0x05 => complex(data, &DIMENSION_UNITS, 1.0),
        // fractions are stored as 0..1
        0x06 => complex(data, &FRACTION_UNITS, 0.01),
        0x10 => (data as i32).to_string(),
        0x11 => format!("0x{data:08x}"),
        0x12 => (if data != 0 { "true" } else { "false" }).into(),
        0x1c => format!("#{data:08x}"),
        0x1d => format!("#{:06x}", data & 0xffffff),
        0x1e => format!("#{:04x}", data & 0xffff),
        0x1f => format!("#{:03x}", data & 0xfff),
        _ => format!("0x{data:08x}"),
    }
}

pub fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// A string value as the body of a resource element, as aapt2 reads it back: `\\`, `\"`,
/// `\'`, `\n` and `\t` escaped, a leading `@` or `?` escaped, the whole in quotes when its
/// whitespace would otherwise be collapsed, and each of its style spans as a tag around the
/// characters it covers (`<b>`, `<font size="12">`, ...).
fn string_xml(pool: &StringPool, i: u32) -> String {
    let text = pool.strings.get(i as usize).map_or("", String::as_str);
    let spans = pool.styles.get(i as usize).map_or(&[][..], Vec::as_slice);
    string_body(text, spans, &pool.strings)
}

fn string_body(text: &str, spans: &[Span], strings: &[String]) -> String {
    // whitespace that aapt2 would collapse: `\n` and `\t` are written escaped, and keep
    let collapses = |c: char| c.is_whitespace() && c != '\n' && c != '\t';
    let quote = text.starts_with(collapses)
        || text.ends_with(collapses)
        || text.contains("  ")
        || text.contains(|c: char| collapses(c) && c != ' ');
    let tag = |s: &Span, open: bool| -> String {
        let name = strings.get(s.name as usize).map_or("span", String::as_str);
        let mut parts = name.split(';');
        let tag = parts.next().unwrap_or("span");
        if !open {
            return format!("</{tag}>");
        }
        let attrs: String = parts
            .filter_map(|a| a.split_once('='))
            .map(|(k, v)| format!(" {k}=\"{}\"", xml_escape(v)))
            .collect();
        format!("<{tag}{attrs}>")
    };
    // spans by where they open, the longest first; they close innermost first
    let mut spans: Vec<&Span> = spans.iter().collect();
    spans.sort_by_key(|s| (s.first, std::cmp::Reverse(s.last)));
    let mut next = spans.into_iter().peekable();
    let mut open: Vec<&Span> = Vec::new();
    let mut out = String::with_capacity(text.len() + 2);
    if quote {
        out.push('"');
    }
    let mut unit = 0u32; // position in UTF-16 units, as spans count
    let mut chars = text.chars();
    loop {
        while let Some(s) = open.last().filter(|s| s.last.wrapping_add(1) <= unit) {
            out.push_str(&tag(s, false));
            open.pop();
        }
        while let Some(s) = next.next_if(|s| s.first <= unit) {
            if s.last.wrapping_add(1) == s.first {
                // a span over no characters: `<br/>`
                out.push_str(&tag(s, true).replacen('>', "/>", 1));
            } else {
                out.push_str(&tag(s, true));
                open.push(s);
            }
        }
        let Some(c) = chars.next() else { break };
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '@' | '?' if unit == 0 => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
        unit += c.len_utf16() as u32;
    }
    for s in open.iter().rev() {
        out.push_str(&tag(s, false));
    }
    if quote {
        out.push('"');
    }
    out
}

/// Decode a binary XML document to text. `names` resolves @references when available.
pub fn decode_xml(d: &[u8], names: Option<&Names>) -> R<String> {
    let empty = Names {
        map: HashMap::new(),
        app: 0x7f,
    };
    Ok(crate::xml::text::decode(
        &crate::xml::read(d)?,
        names.unwrap_or(&empty),
    ))
}

/// Named constants of common framework attributes (`-2` -> `wrap_content`, `0x11` -> `center`).
/// The named values of common framework attributes that are enums. The framework resolves
/// these by name when a manifest or layout is compiled, so the values are the AOSP ones.
fn framework_enum(attr: &str) -> Option<&'static [(u32, &'static str)]> {
    Some(match attr {
        "layout_width" | "layout_height" => {
            &[(0xffffffff, "match_parent"), (0xfffffffe, "wrap_content")]
        }
        "orientation" => &[(0, "horizontal"), (1, "vertical")],
        "visibility" => &[(0, "visible"), (1, "invisible"), (2, "gone")],
        // the manifest
        "installLocation" => &[(0, "auto"), (1, "internalOnly"), (2, "preferExternal")],
        "launchMode" => &[
            (0, "standard"),
            (1, "singleTop"),
            (2, "singleTask"),
            (3, "singleInstance"),
            (4, "singleInstancePerTask"),
        ],
        "screenOrientation" => &[
            (0, "landscape"),
            (1, "portrait"),
            (2, "user"),
            (3, "behind"),
            (4, "sensor"),
            (5, "nosensor"),
            (6, "sensorLandscape"),
            (7, "sensorPortrait"),
            (8, "reverseLandscape"),
            (9, "reversePortrait"),
            (10, "fullSensor"),
            (11, "userLandscape"),
            (12, "userPortrait"),
            (13, "fullUser"),
            (14, "locked"),
            (0xffffffff, "unspecified"),
        ],
        "overScrollMode" => &[(0, "always"), (1, "ifContentScrolls"), (2, "never")],
        "layoutDirection" => &[(0, "ltr"), (1, "rtl"), (2, "inherit"), (3, "locale")],
        "textDirection" => &[
            (0, "inherit"),
            (1, "firstStrong"),
            (2, "anyRtl"),
            (3, "ltr"),
            (4, "rtl"),
            (5, "locale"),
            (6, "firstStrongLtr"),
            (7, "firstStrongRtl"),
        ],
        "textAlignment" => &[
            (0, "inherit"),
            (1, "gravity"),
            (2, "textStart"),
            (3, "textEnd"),
            (4, "center"),
            (5, "viewStart"),
            (6, "viewEnd"),
        ],
        "importantForAccessibility" => {
            &[(0, "auto"), (1, "yes"), (2, "no"), (4, "noHideDescendants")]
        }
        "importantForAutofill" => &[
            (0, "auto"),
            (1, "yes"),
            (2, "no"),
            (4, "yesExcludeDescendants"),
            (8, "noExcludeDescendants"),
        ],
        "descendantFocusability" => &[
            (0, "beforeDescendants"),
            (1, "afterDescendants"),
            (2, "blocksDescendants"),
        ],
        "scrollbarStyle" => &[
            (0, "insideOverlay"),
            (0x1000000, "insideInset"),
            (0x2000000, "outsideOverlay"),
            (0x3000000, "outsideInset"),
        ],
        "layerType" => &[(0, "none"), (1, "software"), (2, "hardware")],
        "drawingCacheQuality" => &[(0, "auto"), (1, "low"), (2, "high")],
        "layoutMode" => &[(0, "clipBounds"), (1, "opticalBounds")],
        "bufferType" => &[(0, "normal"), (1, "spannable"), (2, "editable")],
        "autoSizeTextType" => &[(0, "none"), (1, "uniform")],
        "capitalize" => &[
            (0, "none"),
            (1, "sentences"),
            (2, "words"),
            (3, "characters"),
        ],
        // animations and graphics
        "valueType" => &[
            (0, "floatType"),
            (1, "intType"),
            (2, "pathType"),
            (3, "colorType"),
        ],
        "shape" => &[
            (0, "rectangle"),
            (1, "oval"),
            (2, "line"),
            (3, "ring"),
            (4, "arc"),
        ],
        "ordering" => &[(0, "together"), (1, "sequentially")],
        "strokeLineCap" => &[(0, "butt"), (1, "round"), (2, "square")],
        "strokeLineJoin" => &[(0, "miter"), (1, "round"), (2, "bevel")],
        "menuCategory" => &[
            (0x10000, "container"),
            (0x20000, "system"),
            (0x30000, "secondary"),
            (0x40000, "alternative"),
        ],
        "fillType" => &[(0, "nonZero"), (1, "evenOdd")],
        "textStyle" => &[
            (0, "normal"),
            (1, "bold"),
            (2, "italic"),
            (3, "bold|italic"),
        ],
        "scaleType" => &[
            (0, "matrix"),
            (1, "fitXY"),
            (2, "fitStart"),
            (3, "fitCenter"),
            (4, "fitEnd"),
            (5, "center"),
            (6, "centerCrop"),
            (7, "centerInside"),
        ],
        "ellipsize" => &[(1, "start"), (2, "middle"), (3, "end"), (4, "marquee")],
        _ => return None,
    })
}

fn is_gravity(attr: &str) -> bool {
    matches!(attr, "gravity" | "layout_gravity" | "foregroundGravity")
}

/// The named values of common framework attributes that are flags: the `|` of the names makes
/// the value, as the framework compiles them. `windowSoftInputMode`'s `stateAlwaysHidden`
/// covers `stateHidden` with `stateUnchanged`, so names that name the value together are the
/// ones that spell it.
fn framework_flags(attr: &str) -> Option<&'static [(u32, &'static str)]> {
    Some(match attr {
        // the manifest
        "configChanges" => &[
            (0x00000001, "mcc"),
            (0x00000002, "mnc"),
            (0x00000004, "locale"),
            (0x00000008, "touchscreen"),
            (0x00000010, "keyboard"),
            (0x00000020, "keyboardHidden"),
            (0x00000040, "navigation"),
            (0x00000080, "orientation"),
            (0x00000100, "screenLayout"),
            (0x00000200, "uiMode"),
            (0x00000400, "screenSize"),
            (0x00000800, "smallestScreenSize"),
            (0x00001000, "density"),
            (0x00002000, "layoutDirection"),
            (0x00004000, "colorMode"),
            (0x00008000, "grammaticalGender"),
            (0x08000000, "resourcesUnused"),
            (0x10000000, "fontWeightAdjustment"),
            (0x40000000, "fontScale"),
            (0x80000000, "assetsPaths"),
        ],
        "windowSoftInputMode" => &[
            (0x00, "stateUnspecified"),
            (0x00, "adjustUnspecified"),
            (0x01, "stateUnchanged"),
            (0x02, "stateHidden"),
            (0x03, "stateAlwaysHidden"),
            (0x04, "stateVisible"),
            (0x05, "stateAlwaysVisible"),
            (0x10, "adjustResize"),
            (0x20, "adjustPan"),
            (0x30, "adjustNothing"),
        ],
        "protectionLevel" => &[
            (0x00000000, "normal"),
            (0x00000001, "dangerous"),
            (0x00000002, "signature"),
            (0x00000003, "signatureOrSystem"),
            (0x00000004, "internal"),
            (0x00000010, "privileged"),
            (0x00000010, "system"),
            (0x00000020, "development"),
            (0x00000040, "appop"),
            (0x00000080, "pre23"),
            (0x00000100, "installer"),
            (0x00000200, "verifier"),
            (0x00000400, "preinstalled"),
            (0x00000800, "setup"),
            (0x00001000, "instant"),
            (0x00002000, "runtime"),
            (0x00004000, "oem"),
            (0x00008000, "vendorPrivileged"),
            (0x00010000, "textClassifier"),
            (0x00080000, "configurator"),
            (0x00100000, "incidentReportApprover"),
            (0x00200000, "appPredictor"),
            (0x00400000, "module"),
            (0x00800000, "companion"),
            (0x01000000, "retailDemo"),
            (0x02000000, "recents"),
            (0x04000000, "role"),
            (0x08000000, "knownSigner"),
        ],
        "foregroundServiceType" => &[
            (0x0001, "dataSync"),
            (0x0002, "mediaPlayback"),
            (0x0004, "phoneCall"),
            (0x0008, "location"),
            (0x0010, "connectedDevice"),
            (0x0020, "mediaProjection"),
            (0x0040, "camera"),
            (0x0080, "microphone"),
            (0x0100, "health"),
            (0x0200, "remoteMessaging"),
            (0x0400, "systemExempted"),
            (0x0800, "shortService"),
            (0x2000, "mediaProcessing"),
            (0x40000000, "specialUse"),
        ],
        // widgets
        "inputType" => &[
            (0x00000000, "none"),
            (0x00000001, "text"),
            (0x00000002, "number"),
            (0x00000003, "phone"),
            (0x00000004, "datetime"),
            (0x00000011, "textUri"),
            (0x00000012, "numberPassword"),
            (0x00000014, "date"),
            (0x00000021, "textEmailAddress"),
            (0x00000024, "time"),
            (0x00000031, "textEmailSubject"),
            (0x00000041, "textShortMessage"),
            (0x00000051, "textLongMessage"),
            (0x00000061, "textPersonName"),
            (0x00000071, "textPostalAddress"),
            (0x00000081, "textPassword"),
            (0x00000091, "textVisiblePassword"),
            (0x000000a1, "textWebEditText"),
            (0x000000b1, "textFilter"),
            (0x000000c1, "textPhonetic"),
            (0x000000d1, "textWebEmailAddress"),
            (0x000000e1, "textWebPassword"),
            (0x00001001, "textCapCharacters"),
            (0x00001002, "numberSigned"),
            (0x00002001, "textCapWords"),
            (0x00002002, "numberDecimal"),
            (0x00004001, "textCapSentences"),
            (0x00008001, "textAutoCorrect"),
            (0x00010001, "textAutoComplete"),
            (0x00020001, "textMultiLine"),
            (0x00040001, "textImeMultiLine"),
            (0x00080001, "textNoSuggestions"),
            (0x00100001, "textEnableTextConversionSuggestions"),
        ],
        "imeOptions" => &[
            (0x00000000, "actionUnspecified"),
            (0x00000000, "normal"),
            (0x00000001, "actionNone"),
            (0x00000002, "actionGo"),
            (0x00000003, "actionSearch"),
            (0x00000004, "actionSend"),
            (0x00000005, "actionNext"),
            (0x00000006, "actionDone"),
            (0x00000007, "actionPrevious"),
            (0x01000000, "flagNoPersonalizedLearning"),
            (0x02000000, "flagNoFullscreen"),
            (0x04000000, "flagNavigatePrevious"),
            (0x08000000, "flagNavigateNext"),
            (0x10000000, "flagNoExtractUi"),
            (0x20000000, "flagNoAccessoryAction"),
            (0x40000000, "flagNoEnterAction"),
            (0x80000000, "flagForceAscii"),
        ],
        "numeric" => &[(0x01, "integer"), (0x03, "signed"), (0x05, "decimal")],
        "scrollbars" => &[(0x00, "none"), (0x100, "horizontal"), (0x200, "vertical")],
        "fadingEdge" => &[(0x00, "none"), (0x1000, "horizontal"), (0x2000, "vertical")],
        "persistentDrawingCache" => &[
            (0x00, "none"),
            (0x01, "animation"),
            (0x02, "scrolling"),
            (0x03, "all"),
        ],
        _ => return None,
    })
}

/// Gravity's flags by name, as `android.view.Gravity` has them.
const GRAVITY: [(&str, u32); 14] = [
    ("top", 0x30),
    ("bottom", 0x50),
    ("left", 0x03),
    ("right", 0x05),
    ("center_vertical", 0x10),
    ("fill_vertical", 0x70),
    ("center_horizontal", 0x01),
    ("fill_horizontal", 0x07),
    ("center", 0x11),
    ("fill", 0x77),
    ("clip_vertical", 0x80),
    ("clip_horizontal", 0x08),
    ("start", 0x0080_0003),
    ("end", 0x0080_0005),
];

/// Named constants of common framework attributes (`-2` -> `wrap_content`, `0x11` -> `center`).
pub(crate) fn framework_constant(attr: &str, Value { ty, data }: Value) -> Option<String> {
    if !(0x10..=0x11).contains(&ty) {
        return None;
    }
    if is_gravity(attr) {
        return Some(gravity(data));
    }
    if let Some(f) = framework_flags(attr) {
        return flag_names(f, data);
    }
    framework_enum(attr)?
        .iter()
        .find(|e| e.0 == data)
        .map(|e| e.1.to_string())
}

/// The flags as the names that spell exactly them. Every name whose bits the value has is
/// taken, then the ones the others already cover are out: `textPassword|textMultiLine`,
/// not `text|textPassword|textMultiLine`. `None` when names cannot say the value: it stays
/// the number it was.
fn flag_names(flags: &[(u32, &str)], data: u32) -> Option<String> {
    if data == 0 {
        return flags.first().map(|(_, n)| n.to_string());
    }
    let mut out: Vec<(u32, &str)> = flags
        .iter()
        .filter(|(v, _)| *v != 0 && data & v == *v)
        .copied()
        .collect();
    if out.iter().fold(0, |a, (v, _)| a | v) != data {
        return None; // bits no name covers
    }
    // names can share bits (`textPassword` and `text` both name the class bit), so a name
    // the rest already cover goes, one at a time: two can cover each other, but not both
    let mut i = 0;
    while i < out.len() {
        let rest = out
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .fold(0, |a, (_, (v, _))| a | v);
        if rest == data {
            out.remove(i);
        } else {
            i += 1;
        }
    }
    out.sort_by_key(|(v, _)| *v);
    let names: Vec<&str> = out.iter().map(|(_, n)| *n).collect();
    Some(names.join("|"))
}

/// The value a framework constant names: `wrap_content`, `center_vertical|start`.
pub(crate) fn framework_constant_value(attr: &str, text: &str) -> Option<Value> {
    if is_gravity(attr) {
        let mut data = 0;
        for f in text.split('|') {
            data |= GRAVITY.iter().find(|g| g.0 == f.trim())?.1;
        }
        return Some(Value {
            ty: Value::INT_HEX,
            data,
        });
    }
    if let Some(f) = framework_flags(attr) {
        let mut data = 0;
        for name in text.split('|') {
            data |= f.iter().find(|(_, n)| *n == name.trim())?.0;
        }
        return Some(Value {
            ty: Value::INT_HEX,
            data,
        });
    }
    let data = framework_enum(attr)?.iter().find(|e| e.1 == text)?.0;
    Some(Value {
        ty: Value::INT_DEC,
        data,
    })
}

/// Gravity's flags as names, or the number where names can't say it.
fn gravity(g: u32) -> String {
    let named = gravity_names(g);
    let back = named
        .split('|')
        .filter_map(|n| GRAVITY.iter().find(|x| x.0 == n))
        .fold(0, |a, x| a | x.1);
    if back == g { named } else { format!("0x{g:x}") }
}

fn gravity_names(g: u32) -> String {
    // vertical bits 0x70, horizontal bits 0x07, 0x00800000 = relative (start/end)
    let (v, h, rel) = (g & 0x70, g & 0x07, g & 0x0080_0000 != 0);
    let mut out = Vec::new();
    match (v, h, rel) {
        (0x10, 0x01, false) => out.push("center"),
        (0x70, 0x07, false) => out.push("fill"),
        _ => {
            match h {
                0x03 => out.push(if rel { "start" } else { "left" }),
                0x05 => out.push(if rel { "end" } else { "right" }),
                0x01 => out.push("center_horizontal"),
                0x07 => out.push("fill_horizontal"),
                _ => {}
            }
            match v {
                0x30 => out.push("top"),
                0x50 => out.push("bottom"),
                0x10 => out.push("center_vertical"),
                0x70 => out.push("fill_vertical"),
                _ => {}
            }
        }
    }
    if g & 0x80 != 0 {
        out.push("clip_vertical")
    }
    if g & 0x08 != 0 {
        out.push("clip_horizontal")
    }
    if out.is_empty() {
        format!("0x{g:x}")
    } else {
        out.join("|")
    }
}

/// `values*/` XML files and file-backed resources of a table.
pub struct Decoded {
    /// relative path under res/ -> XML text
    pub values: BTreeMap<String, String>,
    /// (relative path under res/, source path inside the APK)
    pub files: Vec<(String, String)>,
}

/// Where the app package of a table has its values and its file-backed resources.
pub struct Layout {
    /// A values file's chunks, as indices into [`Package::chunks`], by its path under res/. A
    /// file is of one type in one configuration, so most have one chunk.
    pub values: BTreeMap<String, Vec<usize>>,
    /// (relative path under res/, source path inside the APK)
    pub files: Vec<(String, String)>,
}

const PLURALS: [(u32, &str); 6] = [
    (0x01000004, "other"),
    (0x01000005, "zero"),
    (0x01000006, "one"),
    (0x01000007, "two"),
    (0x01000008, "few"),
    (0x01000009, "many"),
];

/// A configuration's entries by index: key, value.
type Entries<'a> = BTreeMap<usize, (u32, &'a EntryValue)>;

/// A type's name: `string`, or `type7` for one the package does not name.
fn type_name(p: &Package, ty: u8) -> String {
    p.type_name(ty)
        .map_or_else(|| format!("type{ty}"), str::to_owned)
}

/// A string value pointing into res/ is a file resource: where the APK has the file.
fn file_source<'a>(t: &'a Table, tname: &str, value: &EntryValue) -> Option<&'a String> {
    let EntryValue::Simple(Value {
        ty: Value::STRING,
        data,
    }) = value
    else {
        return None;
    };
    let src = t.strings.strings.get(*data as usize)?;
    (src.starts_with("res/") && tname != "string").then_some(src)
}

/// A resource's name as XML has it, from `names`, which are the table's.
fn entry_name(names: &Names, id: u32) -> String {
    xml_escape(names.map.get(&id).map_or("unnamed", |(_, n)| n.as_str()))
}

/// The directory suffix of a configuration: `-night`, or nothing for the default.
fn qualifiers(config: &[u8]) -> String {
    match config::name(config) {
        q if q.is_empty() => q,
        q => format!("-{q}"),
    }
}

/// Where the app package has its values, as `values*/` files, and its file-backed resources:
/// what [`decode_table`] decodes, without the text of the values.
pub fn layout(t: &Table, names: &Names) -> Layout {
    let mut values: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut files = Vec::new();
    let chunks = t.app().map_or(&[][..], |p| &p.chunks);
    for (at, c) in chunks.iter().enumerate() {
        let (Chunk::Type(ty), Some(p)) = (c, t.app()) else {
            continue;
        };
        let (tname, qual) = (type_name(p, ty.id), qualifiers(&ty.config));
        let mut valued = false;
        for (i, e) in ty.entries.iter().enumerate() {
            let Some(e) = e else { continue };
            let Some(src) = file_source(t, &tname, &e.value) else {
                valued = true;
                continue;
            };
            let name = entry_name(names, p.id << 24 | (ty.id as u32) << 16 | i as u32);
            let ext = if src.ends_with(".9.png") {
                ".9.png"
            } else {
                src.rfind('.').map_or("", |k| &src[k..])
            };
            let path = format!("{tname}{qual}/{name}{ext}");
            files.push(((ty.id, qual.clone(), i), (path, src.clone())));
        }
        if valued {
            let path = format!("values{qual}/{}.xml", file_for(&tname));
            values.entry(path).or_default().push(at);
        }
    }
    // by type and configuration, then by entry: a path two resources share is the last one's
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Layout {
        values,
        files: files.into_iter().map(|(_, file)| file).collect(),
    }
}

/// The app package's values, as `values*/` files, and its file-backed resources.
pub fn decode_table(t: &Table, names: &Names) -> Decoded {
    let layout = layout(t, names);
    let mut values: BTreeMap<String, String> = layout
        .values
        .iter()
        .map(|(path, chunks)| (path.clone(), values_file(t, names, chunks)))
        .collect();
    values.extend(public(t, names).map(|text| ("values/public.xml".to_owned(), text)));
    Decoded {
        values,
        files: layout.files,
    }
}

fn resources_xml(lines: &[String]) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<resources>\n{}\n</resources>\n",
        lines.join("\n")
    )
}

/// `values/public.xml`: every resource's ID, so that a rebuild keeps them where compiled code
/// expects them. None for a table with no resources.
pub fn public(t: &Table, names: &Names) -> Option<String> {
    let p = t.app()?;
    let mut public: BTreeMap<u32, String> = BTreeMap::new();
    for c in &p.chunks {
        let Chunk::Type(ty) = c else { continue };
        let tname = type_name(p, ty.id);
        let there = ty.entries.iter().enumerate().filter(|(_, e)| e.is_some());
        for (index, _) in there {
            let id = p.id << 24 | (ty.id as u32) << 16 | index as u32;
            public.entry(id).or_insert_with(|| {
                let name = names.map.get(&id).map_or("unnamed", |(_, n)| n.as_str());
                format!(
                    "    <public type=\"{}\" name=\"{}\" id=\"0x{id:08x}\" />",
                    xml_escape(&tname),
                    xml_escape(name)
                )
            });
        }
    }
    let lines: Vec<String> = public.into_values().collect();
    (!lines.is_empty()).then(|| resources_xml(&lines))
}

/// The values file the chunks `chunks` of the app package make, which [`layout`] says: the
/// values of a type in a configuration.
pub fn values_file(t: &Table, names: &Names, chunks: &[usize]) -> String {
    let mut lines: Vec<String> = vec![];
    let Some(p) = t.app() else {
        return resources_xml(&lines);
    };
    let strings = &t.strings.strings;
    // by type, then by entry
    let mut types: BTreeMap<u8, Entries> = BTreeMap::new();
    for at in chunks {
        let Some(Chunk::Type(ty)) = p.chunks.get(*at) else {
            continue;
        };
        let map = types.entry(ty.id).or_default();
        for (i, e) in ty.entries.iter().enumerate() {
            if let Some(e) = e {
                map.insert(i, (e.key, &e.value));
            }
        }
    }
    for (ty, entries) in &types {
        let tname = type_name(p, *ty);
        for (index, (_, entry)) in entries {
            if file_source(t, &tname, entry).is_some() {
                continue;
            }
            let name = entry_name(names, p.id << 24 | (*ty as u32) << 16 | *index as u32);
            let fmt = |v: Value| format_value(v, strings, names);
            // a string with its spans; anything else, a reference say, as itself
            let text = |v: Value| match v.ty {
                Value::STRING => string_xml(&t.strings, v.data),
                _ => xml_escape(&fmt(v)),
            };
            match entry {
                EntryValue::Simple(v) => {
                    let line = match tname.as_str() {
                        "string" => format!("    <string name=\"{name}\">{}</string>", text(*v)),
                        "id" => format!("    <item type=\"id\" name=\"{name}\" />"),
                        "color" | "dimen" | "bool" | "integer" | "fraction" => {
                            format!("    <{tname} name=\"{name}\">{}</{tname}>", text(*v))
                        }
                        _ => format!(
                            "    <item type=\"{tname}\" name=\"{name}\">{}</item>",
                            text(*v)
                        ),
                    };
                    lines.push(line);
                }
                EntryValue::Complex { parent, map: items } => {
                    let mut s = String::new();
                    match tname.as_str() {
                        "style" => {
                            let p = if *parent != 0 {
                                format!(
                                    " parent=\"{}\"",
                                    xml_escape(
                                        names.reference(*parent, '@').trim_start_matches("@style/")
                                    )
                                )
                            } else if name.contains('.') {
                                // without it, a dotted name implies a parent: `A.B` is under `A`
                                " parent=\"\"".into()
                            } else {
                                String::new()
                            };
                            let _ = writeln!(s, "    <style name=\"{name}\"{p}>");
                            for (attr, v) in items {
                                let an = names.reference(*attr, '?');
                                // style items name the attribute bare: `colorPrimary`, `android:windowBackground`
                                let an = an.replacen("?android:attr/", "android:", 1);
                                let an = an.trim_start_matches("?attr/").trim_start_matches('?');
                                // a framework attribute the framework resolves by name: `adjustResize`
                                let body = an
                                    .strip_prefix("android:")
                                    .and_then(|a| framework_constant(a, *v))
                                    .unwrap_or_else(|| text(*v));
                                let _ = writeln!(
                                    s,
                                    "        <item name=\"{}\">{}</item>",
                                    xml_escape(an),
                                    body
                                );
                            }
                            s += "    </style>";
                        }
                        "plurals" => {
                            let _ = writeln!(s, "    <plurals name=\"{name}\">");
                            for (q, v) in items {
                                let qn =
                                    PLURALS.iter().find(|p| p.0 == *q).map_or("other", |p| p.1);
                                let _ = writeln!(
                                    s,
                                    "        <item quantity=\"{qn}\">{}</item>",
                                    text(*v)
                                );
                            }
                            s += "    </plurals>";
                        }
                        "array" => {
                            let tag = if items.iter().all(|(_, v)| v.ty == Value::STRING) {
                                "string-array"
                            } else if items.iter().all(|(_, v)| v.ty == Value::INT_DEC) {
                                "integer-array"
                            } else {
                                "array"
                            };
                            let _ = writeln!(s, "    <{tag} name=\"{name}\">");
                            for (_, v) in items {
                                let _ = writeln!(s, "        <item>{}</item>", text(*v));
                            }
                            let _ = write!(s, "    </{tag}>");
                        }
                        "attr" => {
                            let format = items
                                .iter()
                                .find(|(k, _)| *k == 0x01000000)
                                .map_or(0xffff, |(_, v)| v.data);
                            let kids: Vec<_> = items
                                // the format, min, max and quantity keys, not the framework's
                                // own enum names
                                .iter()
                                .filter(|(k, _)| k & 0xffff_0000 != 0x0100_0000)
                                .collect();
                            let kind = if format & 0x20000 != 0 {
                                "flag"
                            } else {
                                "enum"
                            };
                            if kids.is_empty() {
                                let _ = write!(
                                    s,
                                    "    <attr name=\"{name}\" format=\"{}\" />",
                                    attr_format(format)
                                );
                            } else {
                                let _ = writeln!(s, "    <attr name=\"{name}\">");
                                for (k, v) in kids {
                                    let kn = names.name(*k).unwrap_or("unknown");
                                    let _ = writeln!(
                                        s,
                                        "        <{kind} name=\"{}\" value=\"{}\" />",
                                        xml_escape(kn),
                                        fmt(*v)
                                    );
                                }
                                s += "    </attr>";
                            }
                        }
                        _ => {
                            let _ = writeln!(s, "    <item type=\"{tname}\" name=\"{name}\">");
                            for (k, v) in items {
                                let _ = writeln!(
                                    s,
                                    "        <item name=\"{}\">{}</item>",
                                    xml_escape(&names.reference(*k, '@')),
                                    text(*v)
                                );
                            }
                            s += "    </item>";
                        }
                    }
                    lines.push(s);
                }
            }
        }
    }
    resources_xml(&lines)
}

fn file_for(tname: &str) -> String {
    match tname {
        "string" | "color" | "dimen" | "bool" | "integer" | "style" | "attr" | "fraction"
        | "array" | "id" => format!("{tname}s"),
        "plurals" => "plurals".into(),
        t => format!("{t}s"),
    }
}

fn attr_format(f: u32) -> String {
    let names = [
        (1, "reference"),
        (2, "string"),
        (4, "integer"),
        (8, "boolean"),
        (0x10, "color"),
        (0x20, "float"),
        (0x40, "dimension"),
        (0x80, "fraction"),
    ];
    if f & 0xffff == 0xffff {
        return "reference|string|integer|boolean|color|float|dimension|fraction".into();
    }
    let v: Vec<&str> = names
        .iter()
        .filter(|(b, _)| f & b != 0)
        .map(|x| x.1)
        .collect();
    if v.is_empty() {
        "string".into()
    } else {
        v.join("|")
    }
}

#[cfg(test)]
#[path = "../../tests/apkscope-core/res.rs"]
mod tests;

#[cfg(test)]
#[path = "../../tests/apkscope-core/res_corpus.rs"]
mod corpus;
