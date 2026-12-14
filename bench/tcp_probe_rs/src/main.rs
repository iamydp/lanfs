//! Native TCP RTT + bandwidth probe (std only). Wire-compatible with ../tcp_probe.py.
//! server: tcp_probe server [port]
//! client: tcp_probe client <host> [port] [streams=1,4,8] [secs=4]
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::time::{Duration, Instant};

const BUF: usize = 1 << 20;

fn tune(s: &TcpStream) {
    let _ = s.set_nodelay(true);
}

fn handle(mut c: TcpStream) -> std::io::Result<()> {
    tune(&c);
    let mut m = [0u8; 1];
    c.read_exact(&mut m)?;
    match m[0] {
        b'P' => {
            let mut b = [0u8; 64];
            loop {
                let n = c.read(&mut b)?;
                if n == 0 {
                    return Ok(());
                }
                c.write_all(&b[..n])?;
            }
        }
        b'U' => {
            let mut b = vec![0u8; BUF];
            let mut total: u64 = 0;
            loop {
                let n = c.read(&mut b)?;
                if n == 0 {
                    break;
                }
                total += n as u64;
            }
            c.write_all(&total.to_le_bytes())?;
        }
        b'D' => {
            let mut s = [0u8; 8];
            c.read_exact(&mut s)?;
            let secs = f64::from_le_bytes(s);
            let b = vec![0xA5u8; BUF];
            let end = Instant::now() + Duration::from_secs_f64(secs);
            while Instant::now() < end {
                c.write_all(&b)?;
            }
            c.shutdown(Shutdown::Write)?;
        }
        _ => {}
    }
    Ok(())
}

fn conn(host: &str, port: u16, mode: u8) -> TcpStream {
    let mut s = TcpStream::connect((host, port)).expect("connect");
    tune(&s);
    s.write_all(&[mode]).unwrap();
    s
}

fn rtt(host: &str, port: u16, n: usize) -> Vec<f64> {
    let mut s = conn(host, port, b'P');
    let mut lat = Vec::with_capacity(n);
    let mut b = [0u8; 1];
    for i in 0..n + 200 {
        let t = Instant::now();
        s.write_all(b"x").unwrap();
        s.read_exact(&mut b).unwrap();
        if i >= 200 {
            lat.push(t.elapsed().as_secs_f64() * 1e3);
        }
    }
    lat.sort_by(|a, b| a.partial_cmp(b).unwrap());
    lat
}

fn bulk(host: &str, port: u16, streams: usize, secs: f64, upload: bool) -> f64 {
    let t0 = Instant::now();
    let hs: Vec<_> = (0..streams)
        .map(|_| {
            let host = host.to_string();
            std::thread::spawn(move || -> u64 {
                if upload {
                    let mut s = conn(&host, port, b'U');
                    let b = vec![0x5Au8; BUF];
                    let end = Instant::now() + Duration::from_secs_f64(secs);
                    while Instant::now() < end {
                        s.write_all(&b).unwrap();
                    }
                    s.shutdown(Shutdown::Write).unwrap();
                    let mut r = [0u8; 8];
                    s.read_exact(&mut r).unwrap();
                    u64::from_le_bytes(r)
                } else {
                    let mut s = conn(&host, port, b'D');
                    s.write_all(&secs.to_le_bytes()).unwrap();
                    let mut b = vec![0u8; BUF];
                    let mut total = 0u64;
                    loop {
                        let n = s.read(&mut b).unwrap();
                        if n == 0 {
                            break;
                        }
                        total += n as u64;
                    }
                    total
                }
            })
        })
        .collect();
    let total: u64 = hs.into_iter().map(|h| h.join().unwrap()).sum();
    total as f64 * 8.0 / t0.elapsed().as_secs_f64() / 1e9
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(|s| s.as_str()) {
        Some("server") => {
            let port: u16 = a.get(2).and_then(|p| p.parse().ok()).unwrap_or(7799);
            let l = TcpListener::bind(("0.0.0.0", port)).expect("bind");
            eprintln!("tcp_probe server on :{port}");
            for c in l.incoming().flatten() {
                std::thread::spawn(move || {
                    let _ = handle(c);
                });
            }
        }
        Some("client") => {
            let host = a.get(2).cloned().unwrap_or_else(|| "127.0.0.1".into());
            let port: u16 = a.get(3).and_then(|p| p.parse().ok()).unwrap_or(7799);
            let streams: Vec<usize> = a
                .get(4)
                .map(|s| s.split(',').filter_map(|x| x.parse().ok()).collect())
                .unwrap_or_else(|| vec![1, 4, 8]);
            let secs: f64 = a.get(5).and_then(|p| p.parse().ok()).unwrap_or(4.0);
            let l = rtt(&host, port, 5000);
            let n = l.len();
            println!(
                "{{\"rtt_ms\":{{\"min\":{:.4},\"p50\":{:.4},\"p99\":{:.4}}}",
                l[0],
                l[n / 2],
                l[n * 99 / 100]
            );
            for s in streams {
                let d = bulk(&host, port, s, secs, false);
                let u = bulk(&host, port, s, secs, true);
                println!(",\"streams_{s}\":{{\"download_gbps\":{d:.3},\"upload_gbps\":{u:.3}}}");
            }
            println!("}}");
        }
        _ => eprintln!("usage: tcp_probe server [port] | client <host> [port] [streams] [secs]"),
    }
}
