use woven_kernel::pyjson::{DEPTH_CAP, MAX_INT_DIGITS, ParseError, PyInt, PyStr, Value, loads};

fn nest(n: usize) -> String {
    format!("{{\"x\":{}{}}}", "[".repeat(n - 1), "]".repeat(n - 1))
}

fn string_of(text: &str) -> Vec<u32> {
    match loads(text) {
        Ok(Value::Str(s)) => s.0,
        other => panic!("expected a string for {text:?}, got {other:?}"),
    }
}

#[test]
fn constants() {
    assert_eq!(MAX_INT_DIGITS, 4300);
    assert_eq!(DEPTH_CAP, 1000);
}

#[test]
fn dup_keys_last_wins() {
    let v = loads(r#"{"a":1,"a":2}"#).unwrap();
    assert_eq!(v.get("a"), Some(&Value::Int(PyInt::Small(2))));
    match &v {
        Value::Object(items) => assert_eq!(items.len(), 1),
        other => panic!("not an object: {other:?}"),
    }
}

#[test]
fn dup_keys_keep_first_position() {
    let v = loads(r#"{"a":1,"b":2,"a":3}"#).unwrap();
    match &v {
        Value::Object(items) => {
            assert_eq!(items.len(), 2);
            assert!(items[0].0.eq_str("a") && items[0].1 == Value::Int(PyInt::Small(3)));
            assert!(items[1].0.eq_str("b"));
        }
        other => panic!("not an object: {other:?}"),
    }
}

#[test]
fn ints() {
    let int = |s: &str| loads(s).unwrap();
    assert_eq!(
        int("9223372036854775807"),
        Value::Int(PyInt::Small(i64::MAX))
    );
    assert_eq!(int("9223372036854775808"), Value::Int(PyInt::Big));
    assert_eq!(
        int("-9223372036854775808"),
        Value::Int(PyInt::Small(i64::MIN))
    );
    assert_eq!(int(&"9".repeat(20)), Value::Int(PyInt::Big));
    assert_eq!(int("-0"), Value::Int(PyInt::Small(0)));
}

#[test]
fn int_digit_limit() {
    let nines = |n: usize| "9".repeat(n);
    assert_eq!(loads(&nines(4300)), Ok(Value::Int(PyInt::Big)));
    assert_eq!(loads(&nines(4301)), Err(ParseError::IntTooLong));
    assert_eq!(
        loads(&format!("-{}", nines(4300))),
        Ok(Value::Int(PyInt::Big))
    );
    assert_eq!(
        loads(&format!("-{}", nines(4301))),
        Err(ParseError::IntTooLong)
    );
}

#[test]
fn floats() {
    assert_eq!(loads("1.0"), Ok(Value::Float(1.0)));
    assert_eq!(loads("20e-1"), Ok(Value::Float(2.0)));
    assert_eq!(loads("1E5"), Ok(Value::Float(100000.0)));
    assert_eq!(loads("1e400"), Ok(Value::Float(f64::INFINITY)));
    match loads("-0.0") {
        Ok(Value::Float(f)) => assert!(f == 0.0 && f.is_sign_negative()),
        other => panic!("{other:?}"),
    }
    match loads("NaN") {
        Ok(Value::Float(f)) => assert!(f.is_nan()),
        other => panic!("{other:?}"),
    }
    assert_eq!(loads("Infinity"), Ok(Value::Float(f64::INFINITY)));
    assert_eq!(loads("-Infinity"), Ok(Value::Float(f64::NEG_INFINITY)));
}

#[test]
fn syntax_errors() {
    let bad = [
        "01",
        "+1",
        ".5",
        "1.",
        "-",
        "-NaN",
        "nul",
        "nulll",
        "tru",
        "[1,]",
        r#"{"a":1,}"#,
        "{'a':1}",
        "{1:2}",
        r#"{"a":1} x"#,
        "",
        "\n",
        "\u{feff}{}",
        "\u{a0}{}",
        "\x0c{}",
    ];
    for text in bad {
        assert_eq!(loads(text), Err(ParseError::Syntax), "input {text:?}");
    }
}

#[test]
fn whitespace() {
    assert!(loads(" \t\r\n{\"a\":1}\n ").is_ok());
}

#[test]
fn strings() {
    assert_eq!(loads("\"x\u{1}y\""), Err(ParseError::Syntax));
    assert_eq!(string_of("\"x\u{7f}y\""), vec![0x78, 0x7f, 0x79]);
    assert_eq!(string_of(r#""\/""#), vec![0x2f]);
    assert_eq!(loads(r#""\x""#), Err(ParseError::Syntax));
    assert_eq!(loads(r#""\u12""#), Err(ParseError::Syntax));
    assert_eq!(loads(r#""abc"#), Err(ParseError::Syntax));
    assert_eq!(
        string_of(r#""\"\\\b\f\n\r\tA""#),
        vec![0x22, 0x5c, 8, 12, 10, 13, 9, 0x41]
    );
}

#[test]
fn surrogates() {
    assert_eq!(string_of(r#""\ud800""#), vec![0xD800]);
    assert_eq!(string_of("\"\u{1F600}\""), vec![0x1F600]);
    assert_eq!(string_of(r#""😀""#), vec![0x1F600]);
    // Six-character JSON escapes that must combine into one code point.
    assert_eq!(string_of(r#""\ud83d\ude00""#), vec![0x1F600]);
    assert_eq!(string_of(r#""\uD83D\uDE00""#), vec![0x1F600]);
    assert_eq!(string_of(r#""\udbff\udfff""#), vec![0x10FFFF]);
    assert_eq!(string_of(r#""\ud800\udc00\udc00""#), vec![0x10000, 0xDC00]);
    assert_eq!(loads(r#""\ud800\uZZZZ""#), Err(ParseError::Syntax));
    assert_eq!(string_of(r#""\ud800A""#), vec![0xD800, 0x41]);
    assert_eq!(string_of(r#""\udc00""#), vec![0xDC00]);
    assert_eq!(string_of(r#""\ud800\ud800""#), vec![0xD800, 0xD800]);
    assert_eq!(string_of(r#""\udc00\ud800""#), vec![0xDC00, 0xD800]);
}

#[test]
fn depth() {
    assert!(loads(&nest(999)).is_ok());
    assert!(loads(&nest(1000)).is_ok());
    assert_eq!(loads(&nest(1001)), Err(ParseError::DepthCap));
    let arrays = format!("{}{}", "[".repeat(1001), "]".repeat(1001));
    assert_eq!(loads(&arrays), Err(ParseError::DepthCap));
    assert_eq!(loads("[[[x"), Err(ParseError::Syntax));
}

#[test]
fn deep_input_does_not_overflow_the_stack() {
    let deep = "[".repeat(2_000_000);
    assert_eq!(loads(&deep), Err(ParseError::DepthCap));
}

#[test]
fn scalars_at_top() {
    assert_eq!(loads("5"), Ok(Value::Int(PyInt::Small(5))));
    assert!(matches!(loads("[1]"), Ok(Value::Array(_))));
    assert_eq!(loads("null"), Ok(Value::Null));
    assert_eq!(loads("true"), Ok(Value::Bool(true)));
    assert_eq!(loads("false"), Ok(Value::Bool(false)));
}

#[test]
fn get_on_non_object() {
    assert_eq!(Value::Array(vec![]).get("a"), None);
    assert_eq!(loads("{}").unwrap().get("a"), None);
}

#[test]
fn pystr_helpers() {
    let s = PyStr::from_str("a\u{1F600}");
    assert_eq!(s.0, vec![0x61, 0x1F600]);
    assert!(s.eq_str("a\u{1F600}"));
    assert!(!s.eq_str("a"));
    assert_eq!(s.utf8_len(), Some(5));
    assert_eq!(PyStr(vec![0xD800]).utf8_len(), None);
}
