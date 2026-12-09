use super::*;

/// hand-built DEX: 1 string, 1 type, 1 class_def `a.b.Cls`
pub(crate) fn tiny_dex() -> Vec<u8> {
    let mut d = vec![0u8; 0x70];
    d[..8].copy_from_slice(b"dex\n035\0");
    let put =
        |d: &mut Vec<u8>, off: usize, v: u32| d[off..off + 4].copy_from_slice(&v.to_le_bytes());
    put(&mut d, 0x3C, 0x70); // string_ids
    put(&mut d, 0x44, 0x74); // type_ids
    put(&mut d, 0x60, 1);
    put(&mut d, 0x64, 0x78); // class_defs
    d.resize(0x78 + 32, 0);
    put(&mut d, 0x70, 0x98); // string data offset
    let s = b"\x0aLa/b/Cls;\0";
    d.extend_from_slice(s);
    d
}

#[test]
fn reads_class_name() {
    let d = tiny_dex();
    let dex = Dex::parse(&d).unwrap();
    assert_eq!(dex.class_descriptor(0).unwrap(), "La/b/Cls;");
    assert!(dex.methods(0).unwrap().is_empty());
    assert!(Dex::parse(b"nope").is_err());
}

/// a DEX inflated only through its names: the interface list is past the end, but the
/// superclass (what `refs extends` needs) still reads
#[test]
fn superclass_without_data_section() {
    let mut d = tiny_dex();
    d[0x78 + 8..0x78 + 12].copy_from_slice(&0u32.to_le_bytes()); // extends type 0
    d[0x78 + 12..0x78 + 16].copy_from_slice(&0x10000u32.to_le_bytes()); // interfaces, not inflated
    let dex = Dex::parse(&d).unwrap();
    assert_eq!(dex.superclass(0).unwrap().as_deref(), Some("La/b/Cls;"));
    assert!(dex.class_def(0).is_err());
}

#[test]
fn uleb() {
    let mut o = 0;
    assert_eq!(uleb128(&[0xe5, 0x8e, 0x26], &mut o).unwrap(), 624485);
    assert_eq!(o, 3);
    let mut o = 0;
    assert_eq!(sleb128(&[0x7f], &mut o).unwrap(), -1);
    let mut o = 0;
    assert_eq!(sleb128(&[0x80, 0x7f], &mut o).unwrap(), -128);
}

/// A damaged DEX (bytes shifted under its offsets) holds garbage sizes. Each one is refused as
/// soon as it is read: reading on walked to the end of the file, once per lookup, and turned
/// `decrypt` / `scan` / `search code` on one broken APK into minutes.
#[test]
fn garbage_sizes_refused_at_once() {
    // type list: a prototype has at most 255 parameters, even when 1000 fit in the data
    let mut p = vec![0u8; 8];
    p.extend_from_slice(&1000u32.to_le_bytes());
    p.resize(p.len() + 2000, 0);
    assert!(type_list(&p, 8, MAX_PARAMS).is_err());
    assert!(type_list(&p, 8, u16::MAX as usize).is_ok_and(|t| t.len() == 1000));
    p[8..12].copy_from_slice(&u32::MAX.to_le_bytes()); // past the end of the data
    assert!(type_list(&p, 8, u16::MAX as usize).is_err());
    p[8..12].copy_from_slice(&2u32.to_le_bytes());
    assert_eq!(type_list(&p, 8, MAX_PARAMS).unwrap(), vec![0, 0]);

    // class_data: more members than the id tables hold (tiny_dex has no fields or methods)
    let mut d = tiny_dex();
    let c = d.len();
    d[0x78 + 24..0x78 + 28].copy_from_slice(&(c as u32).to_le_bytes());
    d.extend_from_slice(&[0xe8, 0x07, 0, 0, 0]); // 1000 static fields
    d.resize(c + 4000, 1);
    assert!(Dex::parse(&d).unwrap().class_data(0).is_err());
    // sizes that fit, then a member index past its table
    d[0x50..0x54].copy_from_slice(&5u32.to_le_bytes()); // 5 field ids
    d[c..c + 8].copy_from_slice(&[2, 0, 0, 0, 4, 0, 3, 0]); // 2 static fields: 4, then 4 + 3
    assert!(Dex::parse(&d).unwrap().class_data(0).is_err());
    d[c + 6] = 1; // 4, then 5: still past
    assert!(Dex::parse(&d).unwrap().class_data(0).is_err());
    d[c + 4] = 3; // 3, then 4
    let dex = Dex::parse(&d).unwrap();
    let fields = dex.class_data(0).unwrap().fields;
    assert_eq!(fields.iter().map(|f| f.0).collect::<Vec<_>>(), vec![3, 4]);
}

/// A catch handler jumps into its method's code: a handler list read from garbage is refused
/// at its first address past the code, and a size past the end of the data before any read.
#[test]
fn garbage_handlers_refused() {
    // code item at 0: 2 code units, 1 try; the try item at 20, the handler list at 28
    let mut d = vec![0u8; 16];
    d[6..8].copy_from_slice(&1u16.to_le_bytes());
    d[12..16].copy_from_slice(&2u32.to_le_bytes());
    d.extend_from_slice(&[0; 4]); // insns
    d.extend_from_slice(&[0, 0, 0, 0, 1, 0, 1, 0]); // start 0, 1 unit, handler at list + 1
    d.extend_from_slice(&[1, 1, 5, 1]); // 1 list: 1 handler, type 5 at address 1
    assert_eq!(
        parse_tries(&d, 0, 2).unwrap()[0].handlers,
        vec![(Some(5), 1)]
    );
    d[31] = 2; // address 2: past the 2 code units
    assert!(parse_tries(&d, 0, 2).is_err());
    d[29] = 0; // catch-all only, at address 5
    assert!(parse_tries(&d, 0, 2).is_err());
    d[29] = 0x3f; // 63 handlers: past the end of the data
    assert!(parse_tries(&d, 0, 2).is_err());
}
