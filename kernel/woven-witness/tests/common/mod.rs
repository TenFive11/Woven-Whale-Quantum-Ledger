//! Test certificates, made with the `openssl` CLI exactly as the runner's `MeshPKI` makes them
//! (verification/run_p5_multiheight_testnet.py), in a unique temp dir removed on drop.
//! No key material is committed: every key is generated here, at test time.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// One issued leaf: its key file and its certificate file.
pub struct Leaf {
    pub key: PathBuf,
    pub crt: PathBuf,
}

pub struct Pki {
    pub dir: PathBuf,
    pub ca_crt: PathBuf,
    ca_key: PathBuf,
    serial: PathBuf,
    node_ext: PathBuf,
    pub server: Leaf,
    pub client: Leaf,
}

fn openssl(args: &[&str]) {
    let out = Command::new("openssl")
        .args(args)
        .output()
        .expect("the openssl CLI must be on PATH");
    assert!(
        out.status.success(),
        "openssl {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn s(p: &Path) -> &str {
    p.to_str().expect("temp paths are UTF-8")
}

impl Pki {
    /// A CA and two leaves (`wit-w1` for the server, `val-v1` for the client), as `MeshPKI`.
    pub fn new(tag: &str) -> Pki {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "woven-witness-pki-{tag}-{}-{}-{nanos}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create temp pki dir");
        let ca_key = dir.join("ca_k");
        let ca_crt = dir.join("ca_crt");
        let serial = dir.join("ca_srl");
        openssl(&[
            "ecparam",
            "-name",
            "prime256v1",
            "-genkey",
            "-noout",
            "-out",
            s(&ca_key),
        ]);
        let ca_cfg = dir.join("ca_cnf");
        std::fs::write(
            &ca_cfg,
            "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=WovenP5CA\n\
             [v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n",
        )
        .expect("write ca config");
        openssl(&[
            "req",
            "-x509",
            "-new",
            "-key",
            s(&ca_key),
            "-sha256",
            "-days",
            "1",
            "-subj",
            "/CN=WovenP5CA",
            "-extensions",
            "v3_ca",
            "-config",
            s(&ca_cfg),
            "-out",
            s(&ca_crt),
        ]);
        let node_ext = dir.join("node_ext");
        std::fs::write(
            &node_ext,
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n\
             extendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=IP:127.0.0.1\n",
        )
        .expect("write node extensions");
        let placeholder = Leaf {
            key: PathBuf::new(),
            crt: PathBuf::new(),
        };
        let mut pki = Pki {
            dir,
            ca_crt,
            ca_key,
            serial,
            node_ext,
            server: placeholder,
            client: Leaf {
                key: PathBuf::new(),
                crt: PathBuf::new(),
            },
        };
        pki.server = pki.issue("wit-w1");
        pki.client = pki.issue("val-v1");
        pki
    }

    /// `MeshPKI._issue`: a P-256 key, a CSR, and a CA-signed leaf with the node extensions.
    pub fn issue(&self, name: &str) -> Leaf {
        let key = self.dir.join(format!("{name}_k"));
        let csr = self.dir.join(format!("{name}_csr"));
        let crt = self.dir.join(format!("{name}_crt"));
        openssl(&[
            "ecparam",
            "-name",
            "prime256v1",
            "-genkey",
            "-noout",
            "-out",
            s(&key),
        ]);
        let subj = format!("/CN={name}");
        openssl(&[
            "req",
            "-new",
            "-key",
            s(&key),
            "-subj",
            &subj,
            "-out",
            s(&csr),
        ]);
        let mut args = vec![
            "x509",
            "-req",
            "-in",
            s(&csr),
            "-CA",
            s(&self.ca_crt),
            "-CAkey",
            s(&self.ca_key),
            "-CAserial",
            s(&self.serial),
        ];
        if !self.serial.exists() {
            args.push("-CAcreateserial");
        }
        args.extend([
            "-out",
            s(&crt),
            "-days",
            "1",
            "-sha256",
            "-extfile",
            s(&self.node_ext),
        ]);
        openssl(&args);
        Leaf { key, crt }
    }

    /// A rustls client config (ring provider, TLS 1.3) trusting the CA, authenticating with `leaf`.
    pub fn client_config(&self, leaf: &Leaf) -> Arc<ClientConfig> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = RootCertStore::empty();
        for c in CertificateDer::pem_file_iter(&self.ca_crt).expect("ca pem") {
            roots.add(c.expect("ca cert")).expect("add root");
        }
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&leaf.crt)
            .expect("leaf pem")
            .collect::<Result<_, _>>()
            .expect("leaf cert");
        let key = PrivateKeyDer::from_pem_file(&leaf.key).expect("leaf key");
        Arc::new(
            ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("tls13")
                .with_root_certificates(roots)
                .with_client_auth_cert(chain, key)
                .expect("client auth cert"),
        )
    }
}

impl Drop for Pki {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub fn server_name() -> ServerName<'static> {
    ServerName::try_from("127.0.0.1").expect("ip server name")
}
