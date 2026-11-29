//! Task 6, review focus 1: idle clients release their threads at the 2 s handshake deadline.
//! This is the only test in its binary, so `/proc/self/status` counts the in-process server's
//! threads and this test's, and no other test's.

mod common;

use std::collections::BTreeMap;
use std::io::Write;
use std::net::TcpStream;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rustls::ClientConnection;
use woven_kernel::pyjson::PyStr;
use woven_witness::config::Config;
use woven_witness::server;

use common::{Pki, server_name};

fn threads() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
    status
        .lines()
        .find_map(|l| l.strip_prefix("Threads:"))
        .expect("a Threads: line")
        .trim()
        .parse()
        .expect("a thread count")
}

#[test]
fn idle_clients_release_threads() {
    let pki = Pki::new("srv-idle");
    let cfg = Config {
        witness_id: PyStr::from_str("w1"),
        port: 0,
        db_path: pki.dir.join("idle.db"),
        seed: [7u8; 32],
        pin_to_key: BTreeMap::new(),
        srv_crt: pki.server.crt.clone(),
        srv_key: pki.server.key.clone(),
        ca_crt: pki.ca_crt.clone(),
    };
    let baseline = threads();
    let srv = server::bind(cfg).expect("bind");
    let addr = srv.local_addr().expect("addr");
    thread::spawn(move || match srv.serve() {});

    // 25 clients that connect and send nothing, and 25 that stop after their ClientHello.
    let cli = pki.client_config(&pki.client);
    let mut idle: Vec<TcpStream> = Vec::new();
    for i in 0..50 {
        let mut sock = TcpStream::connect(addr).expect("connect");
        if i % 2 == 1 {
            let mut conn = ClientConnection::new(Arc::clone(&cli), server_name()).expect("client");
            let mut hello = Vec::new();
            while conn.wants_write() {
                conn.write_tls(&mut hello).expect("ClientHello");
            }
            sock.write_all(&hello).expect("send ClientHello");
        }
        idle.push(sock);
    }

    // Every connection has its thread (the accept thread is the + 1).
    let until = Instant::now() + Duration::from_millis(1500);
    let mut peak = threads();
    while peak < baseline + 1 + 50 && Instant::now() < until {
        thread::sleep(Duration::from_millis(10));
        peak = peak.max(threads());
    }
    assert!(
        peak >= baseline + 1 + 50,
        "expected 50 connection threads: baseline {baseline}, peak {peak}"
    );

    thread::sleep(Duration::from_secs(3));
    let after = threads();
    assert!(
        after <= baseline + 1,
        "threads after 3 s: {after}, baseline {baseline} (+ 1 accept thread)"
    );
    drop(idle);
}
