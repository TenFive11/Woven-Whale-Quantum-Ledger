use woven_kernel::canonical::{dumps_default, dumps_sorted_compact, write_str, Field};
use woven_kernel::pyjson::PyStr;

fn esc(cps: &[u32]) -> String {
    let mut out = Vec::new();
    write_str(&mut out, &PyStr(cps.to_vec()));
    String::from_utf8(out).unwrap()
}

#[test]
fn escaping_golden_value() {
    let s = PyStr(vec![0xe9, 0x1f600, 0x7f, 0x2f, 0x22, 0x5c, 0x0a, 0x01]);
    let out = dumps_sorted_compact(&[("lv", Field::Str(&s))]);
    assert_eq!(
        String::from_utf8(out).unwrap(),
        r#"{"lv":"\u00e9\ud83d\ude00\u007f/\"\\\n\u0001"}"#
    );
}

#[test]
fn lone_surrogate_and_short_escapes() {
    assert_eq!(esc(&[0xD800]), r#""\ud800""#);
    assert_eq!(esc(&[0xDFFF]), r#""\udfff""#);
    assert_eq!(esc(&[8]), r#""\b""#);
    assert_eq!(esc(&[12]), r#""\f""#);
    assert_eq!(esc(&[13]), r#""\r""#);
    assert_eq!(esc(&[9]), r#""\t""#);
    assert_eq!(esc(&[0x7e, 0x7f, 0x20]), "\"~\\u007f \"");
}

#[test]
fn golden_signed_body_sorted() {
    let lv = PyStr::from_str("Nil");
    let d = PyStr::from_str(&"ab".repeat(32));
    let w = PyStr::from_str("wit1");
    let k = PyStr::from_str("w1");
    let out = dumps_sorted_compact(&[
        ("v", Field::Int(2)),
        ("w", Field::Str(&w)),
        ("k", Field::Str(&k)),
        ("h", Field::Int(1)),
        ("seq", Field::Int(3)),
        ("mr", Field::Int(0)),
        ("lr", Field::Int(-1)),
        ("lv", Field::Str(&lv)),
        ("d", Field::Str(&d)),
    ]);
    let want = r#"{"d":"abababababababababababababababababababababababababababababababab","h":1,"k":"w1","lr":-1,"lv":"Nil","mr":0,"seq":3,"v":2,"w":"wit1"}"#;
    assert_eq!(String::from_utf8(out).unwrap(), want);
}

#[test]
fn default_refusal_line_and_full_response() {
    let e = PyStr::from_str("bad_request");
    let mut out = dumps_default(&[("ok", Field::Bool(false)), ("error", Field::Str(&e))]);
    out.push(b'\n');
    assert_eq!(out, b"{\"ok\": false, \"error\": \"bad_request\"}\n");

    let sig = "3ec0bc8f71348748f8539e5768010c622d09f095f05856ff3d02d495218d41d9a728d22a48943a5ee5591f1a08f674972d623c397ad35c84cea21d611e5a4d0f";
    let d = "ab".repeat(32);
    let (wid, kid, nil, dd, sg) = (
        PyStr::from_str("wit1"),
        PyStr::from_str("w1"),
        PyStr::from_str("Nil"),
        PyStr::from_str(&d),
        PyStr::from_str(sig),
    );
    let mut line = dumps_default(&[
        ("ok", Field::Bool(true)),
        ("v", Field::Int(2)),
        ("witness_id", Field::Str(&wid)),
        ("key_id", Field::Str(&kid)),
        ("height", Field::Int(1)),
        ("max_seq", Field::Int(3)),
        ("max_round", Field::Int(0)),
        ("lock_round", Field::Int(-1)),
        ("lock_val", Field::Str(&nil)),
        ("op_digest", Field::Str(&dd)),
        ("sig_hex", Field::Str(&sg)),
    ]);
    line.push(b'\n');
    let want = format!("{{\"ok\": true, \"v\": 2, \"witness_id\": \"wit1\", \"key_id\": \"w1\", \"height\": 1, \"max_seq\": 3, \"max_round\": 0, \"lock_round\": -1, \"lock_val\": \"Nil\", \"op_digest\": \"{d}\", \"sig_hex\": \"{sig}\"}}\n");
    assert_eq!(String::from_utf8(line).unwrap(), want);
}

#[test]
fn null_raw_and_empty() {
    let raw = br#"{"a": [1, 2]}"#;
    assert_eq!(
        dumps_sorted_compact(&[("z", Field::Null), ("a", Field::Raw(raw))]),
        br#"{"a":{"a": [1, 2]},"z":null}"#.to_vec()
    );
    assert_eq!(
        dumps_default(&[("n", Field::Null), ("r", Field::Raw(b"[]")), ("t", Field::Bool(true))]),
        br#"{"n": null, "r": [], "t": true}"#.to_vec()
    );
    assert_eq!(dumps_sorted_compact(&[]), b"{}".to_vec());
    assert_eq!(dumps_default(&[("i", Field::Int(i64::MIN))]), b"{\"i\": -9223372036854775808}".to_vec());
}

#[test]
fn guard_markers_exactly_once_each() {
    let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/canonical.rs")).unwrap();
    let ascii: Vec<&str> = src.lines().filter(|l| l.trim_end().ends_with("// guard:ensure_ascii")).collect();
    let sort: Vec<&str> = src.lines().filter(|l| l.trim_end().ends_with("// guard:sort_keys")).collect();
    assert_eq!(ascii.len(), 1);
    assert_eq!(sort.len(), 1);
    assert!(sort[0].contains("sort"));
    assert!(ascii[0].contains("push_unicode_escape"));
}

#[test]
fn matches_python_ensure_ascii_cross_check() {
    // Outputs recorded from python3.13 and python3.12 `json.dumps(s, ensure_ascii=True)`.
    assert_eq!(esc(&[0x7f]), r#""\u007f""#);
    assert_eq!(esc(&[0x1f]), r#""\u001f""#);
    assert_eq!(esc(&[0x7e]), r#""~""#);
    assert_eq!(esc(&[0xe9]), r#""\u00e9""#);
    assert_eq!(esc(&[0x1f600]), r#""\ud83d\ude00""#);
    assert_eq!(esc(&[0x10ffff]), r#""\udbff\udfff""#);
    // A lone-surrogate pair held as two code points is escaped unit by unit, as Python does.
    assert_eq!(esc(&[0xd83d, 0xde00]), r#""\ud83d\ude00""#);
}
