//! `ferro-netsim` (CLI binary: `netsim`): rootless Linux network simulator and deterministic L3 packet engine.
//!
//! `ferro-netsim` combines two cleanly separated layers:
//!
//! 1. **Portable deterministic core** (compiles and tests on Linux and macOS):
//!    - [`topo`] — TOML topology schema, spine-leaf expansion, IP allocation, and unit parsers.
//!    - [`route`] — multi-hop Dijkstra + weighted ECMP + gateway default-route solver.
//!    - [`port`] — exact-rational token/wire-time bandwidth serialization, tail-drop/ECN queueing,
//!      delay, correlated jitter, Bernoulli + Gilbert-Elliott loss, corruption, duplication, and reordering.
//!    - [`packet`] — zero-allocation IPv4/TCP/UDP/ICMP header parser, RFC 1624 incremental checksums,
//!      and SipHash-2-4 flow hashing.
//!    - [`sim`] — single-threaded discrete-event simulation engine ([`sim::Sim`]) with live fault
//!      composition, timed scenario execution, machine lifecycle state transitions, and PCAP taps.
//!    - [`scenario`] — declarative fault-timeline parser and validator.
//!    - [`metrics`], [`events`], [`pcap`], [`service`], [`netfs`], [`gui`], [`doctor`] — Prometheus
//!      text exposition, structured JSONL event bus, PCAP writer, service state machine, FUSE-over-TCP
//!      wire protocol & export confinement, live topology/stats snapshots, and host preflight checks.
//! 2. **Linux runtime** (gated on `target_os = "linux"`): user/net/uts/mount namespaces,
//!    TUN virtual NICs, cgroup v2 freeze/kill/limits, outbound NAT gateway, declarative service
//!    supervisor, rootless FUSE shared storage, Unix control plane, and embedded web GUI.
//!
//! # Deterministic Simulation Quickstart
//!
//! Embedders and tests can construct a [`topo::Topology`] and step [`sim::Sim`] deterministically
//! without requiring Linux namespaces:
//!
//! ```rust
//! use ferro_netsim::port::MonoTime;
//! use ferro_netsim::sim::Sim;
//! use ferro_netsim::topo::Topology;
//!
//! let spec = r#"
//! name = "doctest-wan"
//!
//! [[node]]
//! name = "client"
//! kind = "machine"
//! ip = "10.0.0.1/24"
//!
//! [[node]]
//! name = "server"
//! kind = "machine"
//! ip = "10.0.0.2/24"
//!
//! [[link]]
//! between = ["client", "server"]
//! latency = "25ms"
//! bandwidth = "100Mbps"
//! "#;
//!
//! let topo = Topology::parse_str("doctest.toml", spec).expect("valid topology");
//! assert_eq!(topo.machines.len(), 2);
//! assert_eq!(topo.links.len(), 1);
//!
//! let mut sim: Sim<()> = Sim::new(topo, 64 * 1024 * 1024);
//! assert!(sim.next_event_time().is_none());
//!
//! // Apply and clear a deterministic link outage without any kernel calls.
//! let applied = sim.fault_down("client", "server", None, MonoTime(1_000)).unwrap();
//! assert!(applied.id >= 1);
//! let cleared = sim.fault_clear(Some(applied.id), MonoTime(2_000)).unwrap();
//! assert_eq!(cleared.cleared.len(), 1);
//! ```

#[cfg(target_os = "linux")]
#[doc(hidden)]
pub mod control;
pub mod doctor;
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub mod engine;
pub mod events;
#[cfg(any(target_os = "linux", test))]
pub mod gateway;
pub mod gui;
pub mod metrics;
pub mod netfs;
#[cfg(any(target_os = "linux", test))]
pub mod netlink;
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub mod ns;
pub mod packet;
pub mod pcap;
pub mod port;
pub mod route;
pub mod scenario;
pub mod service;
pub mod sim;
pub mod topo;

/// Shared result alias used across `netsim` subsystems.
pub type Res<T> = Result<T, String>;

#[cfg(target_os = "linux")]
#[doc(hidden)]
pub fn base_dir() -> std::path::PathBuf {
    match std::env::var_os("XDG_RUNTIME_DIR") {
        Some(d) if !d.is_empty() => std::path::Path::new(&d).join("netsim"),
        _ => std::path::PathBuf::from(format!("/tmp/netsim-{}", unsafe { libc::geteuid() })),
    }
}

#[cfg(target_os = "linux")]
#[doc(hidden)]
pub fn run_dir_of(sim: &str) -> String {
    format!("{}/{}", base_dir().display(), sim)
}

#[cfg(target_os = "linux")]
#[doc(hidden)]
pub fn io_err(e: &std::io::Error) -> String {
    e.to_string()
}

#[cfg(target_os = "linux")]
#[doc(hidden)]
pub fn write_all(fd: libc::c_int, s: &[u8]) -> std::io::Result<()> {
    let mut b = s;
    while !b.is_empty() {
        let n = unsafe { libc::write(fd, b.as_ptr().cast(), b.len()) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::WriteZero));
        }
        b = &b[n as usize..];
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) fn test_fd_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}
