use woven_kernel::pyjson::PyStr;
use woven_kernel::witness::advance::{
    advance, read_request, Outcome, Step, Watermark, WitnessConfig,
};

const GOLD_BODY: &str = r#"{"d":"abababababababababababababababababababababababababababababababab","h":1,"k":"w1","lr":-1,"lv":"Nil","mr":0,"seq":3,"v":2,"w":"wit1"}"#;
const GOLD_SIG: &str = "3ec0bc8f71348748f8539e5768010c622d09f095f05856ff3d02d495218d41d9a728d22a48943a5ee5591f1a08f674972d623c397ad35c84cea21d611e5a4d0f";

fn cfg() -> WitnessConfig {
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = i as u8;
    }
    WitnessConfig::new(PyStr::from_str("wit1"), "w1", seed).unwrap()
}

fn ab() -> String {
    "ab".repeat(32)
}

fn wm(h: i64, seq: i64, mr: i64, lr: i64, lv: &str, d: &str) -> Watermark {
    Watermark {
        height: h,
        max_seq: seq,
        max_round: mr,
        lock_round: lr,
        lock_val: PyStr::from_str(lv),
        op_digest: d.to_string(),
    }
}

fn gold() -> Watermark {
    wm(1, 3, 0, -1, "Nil", &ab())
}

/// A request line. Each override is (field, raw JSON text); the text "<missing>" drops the field.
fn req(over: &[(&str, &str)]) -> Vec<u8> {
    let digest = format!("\"{}\"", ab());
    let defaults: Vec<(&str, String)> = vec![
        ("op", "\"ADVANCE\"".into()),
        ("v", "2".into()),
        ("key_id", "\"w1\"".into()),
        ("height", "1".into()),
        ("seq", "3".into()),
        ("max_round", "0".into()),
        ("lock_round", "-1".into()),
        ("lock_val", "\"Nil\"".into()),
        ("op_digest", digest),
    ];
    let mut parts = Vec::new();
    for (k, d) in &defaults {
        let v = over.iter().find(|(ok, _)| ok == k).map(|(_, v)| v.to_string()).unwrap_or(d.clone());
        if v != "<missing>" {
            parts.push(format!("\"{k}\":{v}"));
        }
    }
    format!("{{{}}}\n", parts.join(",")).into_bytes()
}

fn run(prior: Option<&Watermark>, over: &[(&str, &str)]) -> Step {
    advance(&cfg(), prior, &req(over))
}

fn refusal(s: &Step, e: &str) {
    assert_eq!(s.outcome, Outcome::Refusal(leak(e)), "{:?}", s.outcome);
    assert_eq!(s.response_line.as_deref(), Some(format!("{{\"ok\": false, \"error\": \"{e}\"}}\n").as_bytes()));
    assert!(s.signed_body.is_none() && s.signature.is_none());
}

fn leak(e: &str) -> &'static str {
    Box::leak(e.to_string().into_boxed_str())
}

fn silent(s: &Step, prior: Option<&Watermark>) {
    assert_eq!(s.outcome, Outcome::Silence);
    assert!(s.response_line.is_none() && s.signed_body.is_none() && s.signature.is_none());
    assert_eq!(s.watermark_after.as_ref(), prior);
}

fn nothing_stored(s: &Step, prior: Option<&Watermark>) {
    assert_eq!(s.watermark_after.as_ref(), prior);
}

#[test]
fn valid_from_nothing() {
    let s = run(None, &[]);
    assert_eq!(s.outcome, Outcome::Receipt);
    assert_eq!(s.watermark_after, Some(gold()));
    assert_eq!(s.signed_body.as_deref(), Some(GOLD_BODY.as_bytes()));
    assert_eq!(hex(&s.signature.unwrap()), GOLD_SIG);
    let line = format!(
        "{{\"ok\": true, \"v\": 2, \"witness_id\": \"wit1\", \"key_id\": \"w1\", \"height\": 1, \"max_seq\": 3, \"max_round\": 0, \"lock_round\": -1, \"lock_val\": \"Nil\", \"op_digest\": \"{}\", \"sig_hex\": \"{}\"}}\n",
        ab(),
        GOLD_SIG
    );
    assert_eq!(s.response_line.as_deref(), Some(line.as_bytes()));
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn exact_replay() {
    let first = run(None, &[]);
    let g = gold();
    let again = run(Some(&g), &[]);
    assert_eq!(again, first);
}

#[test]
fn equal_seq_conflict() {
    let g = gold();
    let cd = format!("\"{}\"", "cd".repeat(32));
    for over in [
        ("max_round", "1"),
        ("lock_round", "0"),
        ("lock_val", "\"X\""),
        ("op_digest", cd.as_str()),
    ] {
        let s = run(Some(&g), &[over]);
        refusal(&s, "conflicting_equal_sequence_advance");
        nothing_stored(&s, Some(&g));
    }
}

#[test]
fn regressions() {
    let g = gold();
    for over in [
        vec![("height", "0")],
        vec![("seq", "2")],
        vec![("height", "2"), ("seq", "2")],
    ] {
        let s = run(Some(&g), &over);
        refusal(&s, "monotonic_regression");
        nothing_stored(&s, Some(&g));
    }
}

#[test]
fn seq_up_round_down() {
    let p = wm(1, 3, 5, 4, "Nil", &ab());
    let s = run(Some(&p), &[("seq", "4")]);
    assert_eq!(s.outcome, Outcome::Receipt);
    assert_eq!(s.watermark_after, Some(wm(1, 4, 0, -1, "Nil", &ab())));
}

#[test]
fn spoof() {
    let g = gold();
    for k in ["\"w2\"", "5", "null", "<missing>"] {
        let s = run(Some(&g), &[("key_id", k)]);
        refusal(&s, "cross_validator_spoof_refused");
        nothing_stored(&s, Some(&g));
    }
}

#[test]
fn ops() {
    let g = gold();
    let s = run(Some(&g), &[("op", "\"PING\"")]);
    assert_eq!(s.outcome, Outcome::OutOfScope);
    assert!(s.response_line.is_none());
    nothing_stored(&s, Some(&g));
    assert_eq!(run(Some(&g), &[("op", "\"PING\""), ("key_id", "\"w2\"")]).outcome, Outcome::OutOfScope);
    assert_eq!(run(Some(&g), &[("op", "\"QUERY\"")]).outcome, Outcome::OutOfScope);
    refusal(&run(Some(&g), &[("op", "\"QUERY\""), ("key_id", "\"w2\"")]), "cross_validator_spoof_refused");
    for op in ["\"SEED\"", "\"SEED_CHALLENGE\"", "[\"ADVANCE\"]", "<missing>"] {
        refusal(&run(Some(&g), &[("op", op)]), "unknown_op");
    }
}

#[test]
fn protocol() {
    for v in ["<missing>", "3", "true", "\"2\"", "null", "2.5", "99999999999999999999"] {
        refusal(&run(None, &[("v", v)]), "unsupported_protocol");
    }
    for v in ["2.0", "20e-1"] {
        assert_eq!(run(None, &[("v", v)]).outcome, Outcome::Receipt, "{v}");
    }
}

#[test]
fn bad_request() {
    let big30 = "1".repeat(30);
    let seq_big = "9223372036854775808";
    let ascii4097 = format!("\"{}\"", "a".repeat(4097));
    let e2049 = format!("\"{}\"", "é".repeat(2049));
    let up = format!("\"{}\"", "AB".repeat(32));
    let h63 = format!("\"{}\"", "a".repeat(63));
    let h65 = format!("\"{}\"", "a".repeat(65));
    let cases: Vec<(&str, &str)> = vec![
        ("height", "true"), // guard test: bool is not an int
        ("height", "1.0"),
        ("height", "-1"),
        ("height", "NaN"),
        ("height", big30.as_str()),
        ("seq", seq_big),
        ("max_round", "-2"),
        ("lock_round", "-2"),
        ("lock_val", "\"\""),
        ("lock_val", ascii4097.as_str()),
        ("lock_val", "\"\\ud800\""),
        ("lock_val", "5"),
        ("lock_val", e2049.as_str()),
        ("lock_val", "<missing>"),
        ("op_digest", up.as_str()),
        ("op_digest", h63.as_str()),
        ("op_digest", h65.as_str()),
        ("op_digest", "5"),
    ];
    let g = wm(0, 0, -1, -1, "Nil", &ab());
    for (k, v) in cases {
        let s = run(Some(&g), &[(k, v)]);
        refusal(&s, "bad_request");
        nothing_stored(&s, Some(&g));
    }
    // booleans in every integer field
    for k in ["height", "seq", "max_round", "lock_round"] {
        refusal(&run(None, &[(k, "true")]), "bad_request");
        refusal(&run(None, &[(k, "false")]), "bad_request");
    }
}

#[test]
fn bounds_ok() {
    let s = run(None, &[("max_round", "9223372036854775807")]);
    assert_eq!(s.outcome, Outcome::Receipt);
    let a = format!("\"{}\"", "a".repeat(4096));
    assert_eq!(run(None, &[("lock_val", a.as_str())]).outcome, Outcome::Receipt);
    let e = format!("\"{}\"", "é".repeat(2048));
    assert_eq!(run(None, &[("lock_val", e.as_str())]).outcome, Outcome::Receipt);
    let s = run(None, &[("height", "-0")]);
    assert_eq!(s.outcome, Outcome::Receipt);
    assert_eq!(s.watermark_after.unwrap().height, 0);
    let s = run(None, &[("height", "9223372036854775807"), ("seq", "9223372036854775807")]);
    assert_eq!(s.outcome, Outcome::Receipt);
}

#[test]
fn int_digits() {
    let d4300 = "1".repeat(4300);
    let d4301 = "1".repeat(4301);
    refusal(&run(None, &[("height", d4300.as_str())]), "bad_request");
    silent(&run(None, &[("height", d4301.as_str())]), None);
}

#[test]
fn dup_keys() {
    let line = br#"{"op":"ADVANCE","v":2,"key_id":"w1","height":1,"seq":3,"seq":4,"max_round":0,"lock_round":-1,"lock_val":"Nil","op_digest":"abababababababababababababababababababababababababababababababab"}
"#;
    let s = advance(&cfg(), None, line);
    assert_eq!(s.watermark_after.unwrap().max_seq, 4);
    let line = br#"{"op":"PING","op":"ADVANCE","v":2,"key_id":"w1","height":1,"seq":3,"max_round":0,"lock_round":-1,"lock_val":"Nil","op_digest":"abababababababababababababababababababababababababababababababab"}
"#;
    assert_eq!(advance(&cfg(), None, line).outcome, Outcome::Receipt);
}

#[test]
fn no_normalisation() {
    let p = wm(1, 3, 0, -1, "\u{e9}", &ab());
    let s = run(Some(&p), &[("lock_val", "\"e\u{301}\"")]);
    refusal(&s, "conflicting_equal_sequence_advance");
    let s = run(Some(&p), &[("lock_val", "\"\u{e9}\"")]);
    assert_eq!(s.outcome, Outcome::Receipt);
}

#[test]
fn astral_del_solidus() {
    let s = run(None, &[("lock_val", r#""a\/b\ud83d\ude00\u007f""#)]);
    assert_eq!(s.outcome, Outcome::Receipt);
    assert_eq!(
        s.watermark_after.unwrap().lock_val.0,
        vec![0x61, 0x2f, 0x62, 0x1F600, 0x7f]
    );
    let body = String::from_utf8(s.signed_body.unwrap()).unwrap();
    assert!(body.contains(r#""lv":"a/b\ud83d\ude00\u007f""#), "{body}");
    let line = String::from_utf8(s.response_line.unwrap()).unwrap();
    assert!(line.contains(r#""lock_val": "a/b\ud83d\ude00\u007f""#), "{line}");
}

#[test]
fn silence_cases() {
    let g = gold();
    let cases: Vec<Vec<u8>> = vec![
        vec![],
        b"\n".to_vec(),
        vec![0xff],
        vec![0xed, 0xa0, 0x80],
        b"[1]\n".to_vec(),
        [b"\xef\xbb\xbf".to_vec(), req(&[])].concat(),
        [req(&[]).strip_suffix(b"\n").unwrap().to_vec(), b" x\n".to_vec()].concat(),
        req(&[("lock_val", "\"a\u{1}b\"")]),
        req(&[("height", "01")]),
        br#"{"op":"ADVANCE","v":2,"key_id":"w1","he"#.to_vec(),
    ];
    for c in &cases {
        for prior in [None, Some(&g)] {
            let s = advance(&cfg(), prior, c);
            silent(&s, prior);
        }
    }
}

fn nested(depth_total: usize) -> Vec<u8> {
    // the root object is depth 1; "x" holds an array chain bringing the whole document to depth_total
    let inner = depth_total - 1;
    let x = format!("{}{}", "[".repeat(inner), "]".repeat(inner));
    let mut r = String::from_utf8(req(&[])).unwrap();
    r.truncate(r.len() - 2); // drop "}\n"
    r.push_str(&format!(",\"x\":{x}}}\n"));
    r.into_bytes()
}

#[test]
fn depth() {
    // the extra field needs a request larger than one chunk; that is fine below the cap
    for d in [999, 1000] {
        let data = nested(d);
        assert!(data.len() < 65536);
        assert_eq!(advance(&cfg(), None, &data).outcome, Outcome::Receipt, "{d}");
    }
    let s = advance(&cfg(), None, &nested(1001));
    assert_eq!(s.outcome, Outcome::Excluded("depth_cap"));
    assert!(s.response_line.is_none() && s.watermark_after.is_none());
}

#[test]
fn read_loop() {
    // newline inside a request, under 4096 bytes
    let multi = br#"{"op":"ADVANCE","v":2,
"key_id":"w1","height":1,"seq":3,"max_round":0,"lock_round":-1,"lock_val":"Nil","op_digest":"abababababababababababababababababababababababababababababababab"}
"#;
    assert_eq!(advance(&cfg(), None, multi).outcome, Outcome::Receipt);
    // the 4096th byte is the newline, junk after it is never read
    let base = req(&[]);
    let body = &base[..base.len() - 2]; // up to the closing brace, excluded
    let mut v = body.to_vec();
    while v.len() < 4094 {
        v.push(b' ');
    }
    v.push(b'}');
    v.push(b'\n');
    assert_eq!(v.len(), 4096);
    v.extend_from_slice(b"junk");
    let r = read_request(&v);
    assert_eq!(r.len(), 4096);
    assert_eq!(advance(&cfg(), None, &v).outcome, Outcome::Receipt);
    // 4095 bytes then newline then junk is read in two chunks: still ends at the newline chunk
    let big = vec![b'a'; 70000];
    assert_eq!(read_request(&big).len(), 65536);
    silent(&advance(&cfg(), None, &big), None);
    // short data without newline: all of it
    assert_eq!(read_request(b"abc").len(), 3);
    assert_eq!(read_request(b"").len(), 0);
}

#[test]
fn config_rejects_bad_key_id() {
    assert!(WitnessConfig::new(PyStr::from_str("w"), "True", [0; 32]).is_err());
    assert!(WitnessConfig::new(PyStr::from_str("w"), "", [0; 32]).is_err());
}
