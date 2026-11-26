//! Hot-path micro-benchmark (no driver, no admin): `cargo run --release --example hotpath`
use easy_dpi::config::Config;
use easy_dpi::engine::{desync, domains::DomainSet, hold, packet, tls};
use std::hint::black_box;
use std::time::Instant;

fn ipv4_tcp(payload: &[u8]) -> Vec<u8> {
    let mut d = vec![0u8; 40];
    d[0] = 0x45;
    d[8] = 128;
    d[9] = 6;
    d[12..16].copy_from_slice(&[192, 168, 1, 10]);
    d[16..20].copy_from_slice(&[142, 250, 1, 1]);
    d[20..22].copy_from_slice(&50000u16.to_be_bytes());
    d[22..24].copy_from_slice(&443u16.to_be_bytes());
    d[24..28].copy_from_slice(&1000u32.to_be_bytes());
    d[32] = 5 << 4;
    d[33] = 0x18;
    d.extend_from_slice(payload);
    let n = d.len() as u16;
    d[2..4].copy_from_slice(&n.to_be_bytes());
    d
}

fn bench(name: &str, iters: u32, mut f: impl FnMut()) {
    for _ in 0..iters / 10 {
        f();
    }
    let t = Instant::now();
    for _ in 0..iters {
        f();
    }
    let ns = t.elapsed().as_nanos() as f64 / iters as f64;
    println!("{name:<40} {ns:>9.1} ns/op");
}

fn main() {
    let cfg = Config::default();
    let domains = DomainSet::new(&[]);
    let fake = tls::fake_client_hello(&cfg.fake_sni);
    let other = ipv4_tcp(&tls::fake_client_hello("www.example.org"));
    let disc = ipv4_tcp(&tls::fake_client_hello("gateway.discord.gg"));
    let tail = ipv4_tcp(&[0x5a; 300]);

    // what every non-target handshake costs in user space (then it is reinjected as-is)
    bench("classify non-target hello", 2_000_000, || {
        let p = packet::parse(black_box(&other)).unwrap();
        let pl = p.payload(&other);
        let h = tls::parse_client_hello(pl);
        black_box(h.host(pl).is_some_and(|n| domains.matches_bytes(n)));
    });
    // a possible second half arriving while nothing is held
    bench("pass non-held continuation packet", 2_000_000, || {
        let p = packet::parse(black_box(&tail)).unwrap();
        let pl = p.payload(&tail);
        black_box(pl.len() > 5 && pl[0] == 0x16);
    });
    // a large hello: hold the first half, release when the second arrives
    let hello = tls::fake_client_hello("gateway.discord.gg");
    let tls::Hello::Sni { offset, .. } = tls::parse_client_hello(&hello) else { unreachable!() };
    let (a, b) = hello.split_at(offset + 2);
    let key = hold::FlowKey { src: "10.0.0.2".parse().unwrap(), sport: 50000, dst: "1.2.3.4".parse().unwrap() };
    bench("hold + release two-packet hello", 500_000, || {
        let mut t: hold::HoldTable<()> = hold::HoldTable::default();
        let _ = t.start(key, 1000, a, hold::Segment { packet: Vec::new(), addr: () }, std::time::Instant::now());
        let r = t.feed(&key, 1000 + a.len() as u32, b, || hold::Segment { packet: Vec::new(), addr: () });
        black_box(matches!(r, hold::Feed::Ready(_)));
    });
    bench("classify + desync target hello", 500_000, || {
        let p = packet::parse(black_box(&disc)).unwrap();
        let pl = p.payload(&disc);
        let sni = match tls::parse_client_hello(pl) {
            tls::Hello::Sni { offset, len } => Some((offset, len)),
            _ => None,
        };
        black_box(desync::build(&[(&disc[..], p)], sni, &cfg, Some(10), &fake));
    });
}
