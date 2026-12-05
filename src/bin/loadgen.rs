use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::time::Instant;

const CHUNK: usize = 65_536;

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let r = match a.as_slice() {
        [op, addr] if op == "server" => server(addr),
        [op, addr, secs] if op == "client" => client(addr, secs.parse::<f64>().unwrap_or(0.0)),
        _ => Err("usage: loadgen server <bind_addr> | loadgen client <addr> <duration_secs>".into()),
    };
    if let Err(e) = r {
        eprintln!("loadgen: {e}");
        std::process::exit(1);
    }
}

/// Accept connections, read each to EOF, and print one JSON line per connection.
fn server(addr: &str) -> Result<(), String> {
    let l = TcpListener::bind(addr).map_err(|e| format!("bind {addr}: {e}"))?;
    for s in l.incoming() {
        let mut s = s.map_err(|e| format!("accept: {e}"))?;
        let t = Instant::now();
        let mut buf = [0u8; CHUNK];
        let mut n = 0u64;
        loop {
            match s.read(&mut buf) {
                Ok(0) => break,
                Ok(k) => n += k as u64,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let ns = t.elapsed().as_nanos() as u64;
        println!("{{\"bytes\":{n},\"elapsed_ns\":{ns},\"mbps\":{:.3}}}", mbps(n, ns));
    }
    Ok(())
}

/// Connect and write CHUNK-sized chunks until `secs` elapse, then half-close so the
/// server sees EOF and reports its totals.
fn client(addr: &str, secs: f64) -> Result<(), String> {
    let mut s = TcpStream::connect(addr).map_err(|e| format!("connect {addr}: {e}"))?;
    s.set_nodelay(true).ok();
    let buf = vec![0u8; CHUNK];
    let t = Instant::now();
    let mut n = 0u64;
    while t.elapsed().as_secs_f64() < secs {
        let mut off = 0;
        while off < CHUNK {
            match s.write(&buf[off..]) {
                Ok(k) => {
                    off += k;
                    n += k as u64;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("write: {e}")),
            }
        }
    }
    s.shutdown(Shutdown::Write).ok();
    eprintln!("loadgen: sent {n} bytes in {:.3}s", t.elapsed().as_secs_f64());
    Ok(())
}

fn mbps(bytes: u64, elapsed_ns: u64) -> f64 {
    if elapsed_ns == 0 {
        return 0.0;
    }
    bytes as f64 * 8.0 / (elapsed_ns as f64 / 1e9) / 1e6
}