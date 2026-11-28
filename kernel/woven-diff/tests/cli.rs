use std::process::Command;

const GOLD_SIG: &str = "3ec0bc8f71348748f8539e5768010c622d09f095f05856ff3d02d495218d41d9a728d22a48943a5ee5591f1a08f674972d623c397ad35c84cea21d611e5a4d0f";
const GOLD_BODY: &str = r#"{"d":"abababababababababababababababababababababababababababababababab","h":1,"k":"w1","lr":-1,"lv":"Nil","mr":0,"seq":3,"v":2,"w":"wit1"}"#;
const SEED: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

fn b64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            out.push(if i <= c.len() { A[((n >> (18 - 6 * i)) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

fn request() -> String {
    let d = "ab".repeat(32);
    format!(
        "{{\"op\":\"ADVANCE\",\"v\":2,\"key_id\":\"w1\",\"height\":1,\"seq\":3,\"max_round\":0,\"lock_round\":-1,\"lock_val\":\"Nil\",\"op_digest\":\"{d}\"}}\n"
    )
}

fn vector(id: &str, bound: &str, seed: &str, initial: &str, steps: usize) -> String {
    let st: Vec<String> = (0..steps).map(|_| format!("{{\"request_b64\":\"{}\"}}", b64(request().as_bytes()))).collect();
    format!(
        "{{\"id\":\"{id}\",\"source\":\"handwritten\",\"provenance\":{{\"note\":\"t\"}},\"witness_id\":\"wit1\",\"bound_key_id\":\"{bound}\",\"seed_hex\":\"{seed}\",\"initial\":{initial},\"steps\":[{}]}}\n",
        st.join(",")
    )
}

fn run(name: &str, content: &str) -> (i32, String, String) {
    let dir = std::env::temp_dir().join(format!("woven-diff-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("v.jsonl");
    std::fs::write(&p, content).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_woven-diff")).arg(&p).output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    (o.status.code().unwrap(), String::from_utf8(o.stdout).unwrap(), String::from_utf8(o.stderr).unwrap())
}

#[test]
fn two_step_golden() {
    let (code, out, err) = run("two", &vector("g1", "w1", SEED, "null", 2));
    assert_eq!(code, 0, "{err}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 2);
    let resp = format!(
        "{{\"ok\": true, \"v\": 2, \"witness_id\": \"wit1\", \"key_id\": \"w1\", \"height\": 1, \"max_seq\": 3, \"max_round\": 0, \"lock_round\": -1, \"lock_val\": \"Nil\", \"op_digest\": \"{}\", \"sig_hex\": \"{GOLD_SIG}\"}}\n",
        "ab".repeat(32)
    );
    for (i, l) in lines.iter().enumerate() {
        assert!(l.contains("\"outcome\":\"receipt\""), "{l}");
        assert!(l.contains(&format!("\"step\":{i}")), "{l}");
        assert!(l.contains("\"impl\":\"rust\""), "{l}");
        assert!(l.contains("\"error\":null"), "{l}");
        assert!(l.contains("\"id\":\"g1\""), "{l}");
        assert!(l.contains(&format!("\"sig_hex\":\"{GOLD_SIG}\"")), "{l}");
        assert!(l.contains(&format!("\"response_line_b64\":\"{}\"", b64(resp.as_bytes()))), "{l}");
        assert!(l.contains(&format!("\"signed_body_b64\":\"{}\"", b64(GOLD_BODY.as_bytes()))), "{l}");
        assert!(l.contains("\"watermark_after\":{"), "{l}");
        assert!(l.contains("\"lock_val\":\"Nil\""), "{l}");
        assert!(l.contains("\"lock_round\":-1"), "{l}");
    }
}

#[test]
fn state_carries_and_initial_is_used() {
    let init = format!(
        "{{\"height\":2,\"max_seq\":0,\"max_round\":0,\"lock_round\":-1,\"lock_val\":\"x\\ud83d\\ude00\",\"op_digest\":\"{}\"}}",
        "cd".repeat(32)
    );
    let (code, out, err) = run("init", &vector("i1", "w1", SEED, &init, 1));
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("\"outcome\":\"refusal\""), "{out}");
    assert!(out.contains("\"error\":\"monotonic_regression\""), "{out}");
    assert!(out.contains("\"lock_val\":\"x\\ud83d\\ude00\""), "{out}");
    assert!(out.contains("\"signed_body_b64\":null"), "{out}");
    assert!(out.contains("\"sig_hex\":null"), "{out}");
}

#[test]
fn silence_has_null_fields() {
    let s = format!(
        "{{\"id\":\"s\",\"source\":\"x\",\"provenance\":{{}},\"witness_id\":\"wit1\",\"bound_key_id\":\"w1\",\"seed_hex\":\"{SEED}\",\"initial\":null,\"steps\":[{{\"request_b64\":\"\"}}]}}\n"
    );
    let (code, out, _) = run("sil", &s);
    assert_eq!(code, 0);
    assert!(out.contains("\"outcome\":\"silence\""), "{out}");
    assert!(out.contains("\"watermark_after\":null"), "{out}");
}

fn invalid(name: &str, content: &str, id: &str) {
    let (code, out, err) = run(name, content);
    assert_eq!(code, 2, "{name}: {err}");
    assert!(err.contains(&format!("vector {id}:")), "{name}: {err}");
    assert!(out.is_empty(), "{name}: {out}");
}

#[test]
fn rejects_bad_bound_key_ids() {
    for bad in ["True", "None", "nan", "1x", "", "a b"] {
        invalid(bad, &vector("bk", bad, SEED, "null", 1), "bk");
    }
}

#[test]
fn rejects_bad_vectors() {
    invalid("seed-short", &vector("v", "w1", &SEED[2..], "null", 1), "v");
    invalid("seed-nonhex", &vector("v", "w1", &SEED.replace('0', "g"), "null", 1), "v");
    invalid("initial-str", &vector("v", "w1", SEED, "\"x\"", 1), "v");
    invalid("initial-missing", &vector("v", "w1", SEED, "{\"height\":1}", 1), "v");
    invalid("initial-bool", &vector("v", "w1", SEED, "{\"height\":true,\"max_seq\":0,\"max_round\":0,\"lock_round\":-1,\"lock_val\":\"\",\"op_digest\":\"\"}", 1), "v");
    invalid("bad-b64", &vector("v", "w1", SEED, "null", 1).replace("\"request_b64\":\"", "\"request_b64\":\"!"), "v");
    invalid("no-id", "{\"source\":\"x\"}\n", "<unknown>");
    invalid("not-json", "{nope\n", "<unknown>");
    invalid("no-steps", "{\"id\":\"q\",\"source\":\"x\",\"provenance\":{},\"witness_id\":\"w\",\"bound_key_id\":\"w1\",\"seed_hex\":\"00\",\"initial\":null}\n", "q");
}

#[test]
fn upper_case_seed_accepted_and_usage() {
    let (code, _, err) = run("upper", &vector("u", "w1", &SEED.to_uppercase(), "null", 1));
    assert_eq!(code, 0, "{err}");
    let o = Command::new(env!("CARGO_BIN_EXE_woven-diff")).output().unwrap();
    assert_eq!(o.status.code(), Some(2));
}
