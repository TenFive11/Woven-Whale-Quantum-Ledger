use woven_kernel::crypto::{public_key, sign};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn unhex32(s: &str) -> [u8; 32] {
    let mut o = [0u8; 32];
    for i in 0..32 {
        o[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    o
}

#[test]
fn rfc8032_test1() {
    let seed = unhex32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    assert_eq!(hex(&public_key(&seed)), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    assert_eq!(
        hex(&sign(&seed, b"")),
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    );
}

#[test]
fn golden_over_signed_body() {
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = i as u8;
    }
    assert_eq!(hex(&public_key(&seed)), "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8");
    let body = br#"{"d":"abababababababababababababababababababababababababababababababab","h":1,"k":"w1","lr":-1,"lv":"Nil","mr":0,"seq":3,"v":2,"w":"wit1"}"#;
    assert_eq!(
        hex(&sign(&seed, body)),
        "3ec0bc8f71348748f8539e5768010c622d09f095f05856ff3d02d495218d41d9a728d22a48943a5ee5591f1a08f674972d623c397ad35c84cea21d611e5a4d0f"
    );
}
