use woven_kernel::keyid::key_id_conforms;

#[test]
fn conforming() {
    for s in ["w1", "e1", "a", "true", "Nan", "inf1", "A_b.c-d"] {
        assert!(key_id_conforms(s), "{s}");
    }
    assert!(key_id_conforms(&format!("a{}", "b".repeat(63))));
}

#[test]
fn non_conforming() {
    assert!(!key_id_conforms(&format!("a{}", "b".repeat(64))));
    for s in ["", "1a", "-a", "a b", "é", "True", "False", "None", "nan", "inf", "a\n", "_a", "a/b"] {
        assert!(!key_id_conforms(s), "{s:?}");
    }
}
