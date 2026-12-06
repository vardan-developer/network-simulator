//! Declarative TOML fault scenario parser and validator.
//!
//! Scenarios describe time-ordered fault injection sequences (`[[event]]` blocks with `at`,
//! `action`, and optional `duration`) executed deterministically against a running simulation
//! via `netsim scenario run`.
//!
//! # Example
//!
//! ```rust
//! use ferro_netsim::scenario::parse_scenario_str;
//!
//! let src = r#"
//! [[event]]
//! at = "1s"
//! action = "delay"
//! a = "a"
//! b = "b"
//! delay = "50ms"
//! duration = "5s"
//! "#;
//! let events = parse_scenario_str("demo.toml", src).unwrap();
//! assert_eq!(events.len(), 1);
//! assert_eq!(events[0].at_ns, 1_000_000_000);
//! ```

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::HashSet;
use std::path::Path;

use serde::{Deserialize, Serialize};
use toml::Spanned;

use crate::port::JitterDist;
use crate::topo::{
    LinkDir, MAX_BW_BPS, at_err, line_at, parse_corr, parse_cpu_quota, parse_duration,
    parse_jitter_dist, parse_link_dir, parse_memory_limit, parse_prob, parse_rate,
};

pub const MAX_SCENARIO_EVENTS: usize = 4_096;
pub const MAX_FAULT_DURATION_NS: u64 = 365 * 24 * 3600 * 1_000_000_000;
pub const MIN_FLAP_PERIOD_NS: u64 = 100_000;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum LossSpec {
    Bernoulli {
        p: f64,
    },
    GilbertElliott {
        p_bad: f64,
        p_good: f64,
        loss_bad: f64,
        #[serde(default)]
        loss_good: f64,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FaultSpec {
    Down {
        a: String,
        b: String,
        #[serde(default)]
        index: Option<usize>,
    },
    Flap {
        a: String,
        b: String,
        #[serde(default)]
        index: Option<usize>,
        up_ns: u64,
        down_ns: u64,
    },
    Loss {
        a: String,
        b: String,
        #[serde(default)]
        index: Option<usize>,
        #[serde(default)]
        dir: LinkDir,
        model: LossSpec,
    },
    Corrupt {
        a: String,
        b: String,
        #[serde(default)]
        index: Option<usize>,
        #[serde(default)]
        dir: LinkDir,
        p: f64,
    },
    Duplicate {
        a: String,
        b: String,
        #[serde(default)]
        index: Option<usize>,
        #[serde(default)]
        dir: LinkDir,
        p: f64,
    },
    Reorder {
        a: String,
        b: String,
        #[serde(default)]
        index: Option<usize>,
        #[serde(default)]
        dir: LinkDir,
        p: f64,
        delay_ns: u64,
    },
    Delay {
        a: String,
        b: String,
        #[serde(default)]
        index: Option<usize>,
        #[serde(default)]
        dir: LinkDir,
        add_ns: u64,
    },
    Jitter {
        a: String,
        b: String,
        #[serde(default)]
        index: Option<usize>,
        #[serde(default)]
        dir: LinkDir,
        add_ns: u64,
        #[serde(default)]
        dist: Option<JitterDist>,
        #[serde(default)]
        corr: Option<f64>,
    },
    Throttle {
        a: String,
        b: String,
        #[serde(default)]
        index: Option<usize>,
        #[serde(default)]
        dir: LinkDir,
        bw_bps: u64,
    },
    Mtu {
        a: String,
        b: String,
        #[serde(default)]
        index: Option<usize>,
        #[serde(default)]
        dir: LinkDir,
        mtu: usize,
    },
    Blackhole {
        a: String,
        b: String,
        #[serde(default)]
        index: Option<usize>,
        #[serde(default)]
        dir: LinkDir,
    },
    Partition {
        groups: Vec<Vec<String>>,
    },
    Isolate {
        machine: String,
    },
    Pause {
        machine: String,
    },
    Crash {
        machine: String,
    },
    Cpu {
        machine: String,
        quota_us: u64,
        period_us: u64,
    },
    Memory {
        machine: String,
        limit_bytes: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum ScenarioAction {
    Fault {
        spec: FaultSpec,
        #[serde(default)]
        duration_ns: Option<u64>,
    },
    Resume {
        machine: String,
    },
    Restart {
        machine: String,
    },
    Clear {},
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScenarioEvent {
    pub at_ns: u64,
    pub action: ScenarioAction,
}

fn check_prob_01(name: &str, p: f64) -> Result<(), String> {
    if !p.is_finite() || !(0.0..=1.0).contains(&p) {
        return Err(format!("{name} must be finite in [0.0, 1.0], got {p}"));
    }
    Ok(())
}

fn check_prob_pos(name: &str, p: f64) -> Result<(), String> {
    if !p.is_finite() || !(p > 0.0 && p <= 1.0) {
        return Err(format!("{name} must be finite in (0.0, 1.0], got {p}"));
    }
    Ok(())
}

pub fn validate_duration_opt(duration_ns: Option<u64>) -> Result<(), String> {
    if let Some(d) = duration_ns {
        if d == 0 || d > MAX_FAULT_DURATION_NS {
            return Err(format!("duration_ns must be in 1..={MAX_FAULT_DURATION_NS}, got {d}"));
        }
    }
    Ok(())
}

pub fn validate_fault_spec(spec: &FaultSpec, duration_ns: Option<u64>) -> Result<(), String> {
    validate_duration_opt(duration_ns)?;
    match spec {
        FaultSpec::Down { .. } | FaultSpec::Blackhole { .. } => {}
        FaultSpec::Flap { up_ns, down_ns, .. } => {
            if *up_ns < MIN_FLAP_PERIOD_NS || *up_ns > MAX_FAULT_DURATION_NS {
                return Err(format!("flap up_ns must be in {MIN_FLAP_PERIOD_NS}..={MAX_FAULT_DURATION_NS}, got {up_ns}"));
            }
            if *down_ns < MIN_FLAP_PERIOD_NS || *down_ns > MAX_FAULT_DURATION_NS {
                return Err(format!("flap down_ns must be in {MIN_FLAP_PERIOD_NS}..={MAX_FAULT_DURATION_NS}, got {down_ns}"));
            }
        }
        FaultSpec::Loss { model, .. } => match model {
            LossSpec::Bernoulli { p } => check_prob_pos("p", *p)?,
            LossSpec::GilbertElliott { p_bad, p_good, loss_bad, loss_good } => {
                check_prob_01("p_bad", *p_bad)?;
                check_prob_01("p_good", *p_good)?;
                check_prob_01("loss_bad", *loss_bad)?;
                check_prob_01("loss_good", *loss_good)?;
            }
        },
        FaultSpec::Corrupt { p, .. } | FaultSpec::Duplicate { p, .. } => check_prob_pos("p", *p)?,
        FaultSpec::Reorder { p, delay_ns, .. } => {
            check_prob_pos("p", *p)?;
            if *delay_ns > MAX_FAULT_DURATION_NS {
                return Err(format!("reorder delay_ns exceeds max {MAX_FAULT_DURATION_NS}"));
            }
        }
        FaultSpec::Delay { add_ns, .. } => {
            if *add_ns > MAX_FAULT_DURATION_NS {
                return Err(format!("delay add_ns exceeds max {MAX_FAULT_DURATION_NS}"));
            }
        }
        FaultSpec::Jitter { add_ns, corr, .. } => {
            if *add_ns > MAX_FAULT_DURATION_NS {
                return Err(format!("jitter add_ns exceeds max {MAX_FAULT_DURATION_NS}"));
            }
            if let Some(c) = corr {
                if !c.is_finite() || !(0.0..1.0).contains(c) {
                    return Err(format!("jitter corr must be finite in [0.0, 1.0), got {c}"));
                }
            }
        }
        FaultSpec::Throttle { bw_bps, .. } => {
            if *bw_bps == 0 || *bw_bps > MAX_BW_BPS {
                return Err(format!("bw_bps must be in 1..={MAX_BW_BPS}, got {bw_bps}"));
            }
        }
        FaultSpec::Mtu { mtu, .. } => {
            if !(68..=65535).contains(mtu) {
                return Err(format!("mtu must be in 68..=65535, got {mtu}"));
            }
        }
        FaultSpec::Partition { groups } => {
            if groups.len() < 2 {
                return Err("partition requires at least 2 groups".into());
            }
            let mut seen = HashSet::new();
            for (gi, g) in groups.iter().enumerate() {
                if g.is_empty() {
                    return Err(format!("partition group {gi} must not be empty"));
                }
                for m in g {
                    if m.is_empty() {
                        return Err("partition machine name must not be empty".into());
                    }
                    if !seen.insert(m.as_str()) {
                        return Err(format!("duplicate machine '{m}' in partition groups"));
                    }
                }
            }
        }
        FaultSpec::Isolate { machine } | FaultSpec::Pause { machine } | FaultSpec::Crash { machine } => {
            if machine.is_empty() {
                return Err("machine name must not be empty".into());
            }
        }
        FaultSpec::Cpu { machine, quota_us, period_us } => {
            if machine.is_empty() {
                return Err("machine name must not be empty".into());
            }
            if *period_us != 100_000 {
                return Err(format!("cpu period_us must be 100000, got {period_us}"));
            }
            if !(1_000..=102_400_000).contains(quota_us) {
                return Err(format!("cpu quota_us must be in 1000..=102400000, got {quota_us}"));
            }
        }
        FaultSpec::Memory { machine, limit_bytes } => {
            if machine.is_empty() {
                return Err("machine name must not be empty".into());
            }
            const MIN_MEM: u64 = 4 * 1024 * 1024;
            const MAX_MEM: u64 = u64::MAX / 2;
            if *limit_bytes < MIN_MEM || *limit_bytes > MAX_MEM {
                return Err(format!("memory limit_bytes must be in {MIN_MEM}..={MAX_MEM}, got {limit_bytes}"));
            }
        }
    }
    Ok(())
}

pub fn validate_scenario_events(events: &[ScenarioEvent]) -> Result<(), String> {
    if events.is_empty() {
        return Err("scenario must contain at least one [[event]]".into());
    }
    if events.len() > MAX_SCENARIO_EVENTS {
        return Err(format!("scenario has {} events, max is {MAX_SCENARIO_EVENTS}", events.len()));
    }
    for (idx, ev) in events.iter().enumerate() {
        if ev.at_ns > MAX_FAULT_DURATION_NS {
            return Err(format!("event[{idx}]: at_ns exceeds max {MAX_FAULT_DURATION_NS}"));
        }
        match &ev.action {
            ScenarioAction::Fault { spec, duration_ns } => {
                validate_fault_spec(spec, *duration_ns).map_err(|e| format!("event[{idx}]: {e}"))?;
            }
            ScenarioAction::Resume { machine } | ScenarioAction::Restart { machine } => {
                if machine.is_empty() {
                    return Err(format!("event[{idx}]: machine name must not be empty"));
                }
            }
            ScenarioAction::Clear {} => {}
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- TOML parser

#[derive(Deserialize)]
#[serde(untagged)]
enum Scalar {
    Str(String),
    Int(i64),
    Float(f64),
}

impl Scalar {
    fn as_str(&self) -> String {
        match self {
            Scalar::Str(s) => s.clone(),
            Scalar::Int(i) => i.to_string(),
            Scalar::Float(f) => f.to_string(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScenarioRaw {
    #[allow(dead_code)]
    name: Option<String>,
    #[serde(default)]
    event: Vec<Spanned<ScenarioEventRaw>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScenarioEventRaw {
    at: Option<Spanned<Scalar>>,
    action: Option<Spanned<String>>,
    duration: Option<Spanned<Scalar>>,
    between: Option<Spanned<Vec<Spanned<String>>>>,
    a: Option<Spanned<String>>,
    b: Option<Spanned<String>>,
    index: Option<Spanned<i64>>,
    dir: Option<Spanned<String>>,
    up: Option<Spanned<Scalar>>,
    down: Option<Spanned<Scalar>>,
    p: Option<Spanned<Scalar>>,
    loss: Option<Spanned<Scalar>>,
    p_bad: Option<Spanned<Scalar>>,
    p_good: Option<Spanned<Scalar>>,
    loss_bad: Option<Spanned<Scalar>>,
    loss_good: Option<Spanned<Scalar>>,
    delay: Option<Spanned<Scalar>>,
    jitter: Option<Spanned<Scalar>>,
    dist: Option<Spanned<String>>,
    corr: Option<Spanned<Scalar>>,
    bw: Option<Spanned<Scalar>>,
    bandwidth: Option<Spanned<Scalar>>,
    mtu: Option<Spanned<i64>>,
    groups: Option<Spanned<Vec<Spanned<Vec<Spanned<String>>>>>>,
    machine: Option<Spanned<String>>,
    cpu: Option<Spanned<Scalar>>,
    quota: Option<Spanned<Scalar>>,
    memory: Option<Spanned<String>>,
    size: Option<Spanned<String>>,
}

pub fn parse_scenario_file(path: &Path) -> Result<Vec<ScenarioEvent>, String> {
    let src = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse_scenario_str(&path.display().to_string(), &src)
}

pub fn parse_scenario_str(file: &str, src: &str) -> Result<Vec<ScenarioEvent>, String> {
    let raw: ScenarioRaw = toml::from_str(src).map_err(|e| {
        let line = e.span().map_or(1, |s| line_at(src, s.start));
        format!("{file}:{line}: {}", e.message())
    })?;
    if raw.event.is_empty() {
        return Err(format!("{file}:1: scenario must contain at least one [[event]]"));
    }
    if raw.event.len() > MAX_SCENARIO_EVENTS {
        return Err(format!(
            "{file}:1: scenario has {} events, max is {MAX_SCENARIO_EVENTS}",
            raw.event.len()
        ));
    }

    let mut events = Vec::with_capacity(raw.event.len());
    for sp_ev in raw.event {
        let ev_start = sp_ev.span().start;
        let ev = sp_ev.into_inner();
        let at_sp = ev.at.as_ref().ok_or_else(|| at_err(file, src, ev_start, "event is missing 'at'"))?;
        let at_ns = parse_duration(&at_sp.get_ref().as_str())
            .map_err(|e| at_err(file, src, at_sp.span().start, &e))?;
        if at_ns > MAX_FAULT_DURATION_NS {
            return Err(at_err(file, src, at_sp.span().start, &format!("at exceeds max {MAX_FAULT_DURATION_NS}ns")));
        }

        let act_sp = ev.action.as_ref().ok_or_else(|| at_err(file, src, ev_start, "event is missing 'action'"))?;
        let act_start = act_sp.span().start;
        let act = act_sp.get_ref().as_str();

        let allowed: &[&str] = match act {
            "down" => &["between", "a", "b", "index", "duration"],
            "flap" => &["between", "a", "b", "index", "up", "down", "duration"],
            "loss" => &["between", "a", "b", "index", "dir", "p", "loss", "p_bad", "p_good", "loss_bad", "loss_good", "duration"],
            "corrupt" | "duplicate" => &["between", "a", "b", "index", "dir", "p", "duration"],
            "reorder" => &["between", "a", "b", "index", "dir", "p", "delay", "duration"],
            "delay" => &["between", "a", "b", "index", "dir", "delay", "duration"],
            "jitter" => &["between", "a", "b", "index", "dir", "jitter", "dist", "corr", "duration"],
            "throttle" => &["between", "a", "b", "index", "dir", "bw", "bandwidth", "duration"],
            "mtu" => &["between", "a", "b", "index", "dir", "mtu", "duration"],
            "blackhole" => &["between", "a", "b", "index", "dir", "duration"],
            "partition" => &["groups", "duration"],
            "isolate" | "pause" | "crash" => &["machine", "duration"],
            "cpu" => &["machine", "cpu", "quota", "duration"],
            "memory" => &["machine", "memory", "size", "duration"],
            "resume" | "restart" => &["machine"],
            "clear" => &[],
            other => return Err(at_err(file, src, act_start, &format!("unknown action '{other}'"))),
        };

        let present: [(&str, Option<usize>); 27] = [
            ("duration", ev.duration.as_ref().map(|s| s.span().start)),
            ("between", ev.between.as_ref().map(|s| s.span().start)),
            ("a", ev.a.as_ref().map(|s| s.span().start)),
            ("b", ev.b.as_ref().map(|s| s.span().start)),
            ("index", ev.index.as_ref().map(|s| s.span().start)),
            ("dir", ev.dir.as_ref().map(|s| s.span().start)),
            ("up", ev.up.as_ref().map(|s| s.span().start)),
            ("down", ev.down.as_ref().map(|s| s.span().start)),
            ("p", ev.p.as_ref().map(|s| s.span().start)),
            ("loss", ev.loss.as_ref().map(|s| s.span().start)),
            ("p_bad", ev.p_bad.as_ref().map(|s| s.span().start)),
            ("p_good", ev.p_good.as_ref().map(|s| s.span().start)),
            ("loss_bad", ev.loss_bad.as_ref().map(|s| s.span().start)),
            ("loss_good", ev.loss_good.as_ref().map(|s| s.span().start)),
            ("delay", ev.delay.as_ref().map(|s| s.span().start)),
            ("jitter", ev.jitter.as_ref().map(|s| s.span().start)),
            ("dist", ev.dist.as_ref().map(|s| s.span().start)),
            ("corr", ev.corr.as_ref().map(|s| s.span().start)),
            ("bw", ev.bw.as_ref().map(|s| s.span().start)),
            ("bandwidth", ev.bandwidth.as_ref().map(|s| s.span().start)),
            ("mtu", ev.mtu.as_ref().map(|s| s.span().start)),
            ("groups", ev.groups.as_ref().map(|s| s.span().start)),
            ("machine", ev.machine.as_ref().map(|s| s.span().start)),
            ("cpu", ev.cpu.as_ref().map(|s| s.span().start)),
            ("quota", ev.quota.as_ref().map(|s| s.span().start)),
            ("memory", ev.memory.as_ref().map(|s| s.span().start)),
            ("size", ev.size.as_ref().map(|s| s.span().start)),
        ];
        for (fname, span_opt) in present {
            if let Some(off) = span_opt {
                if !allowed.contains(&fname) {
                    return Err(at_err(file, src, off, &format!("field '{fname}' is not allowed for action '{act}'")));
                }
            }
        }

        let duration_ns = match ev.duration {
            Some(ref sp) => {
                let d = parse_duration(&sp.get_ref().as_str())
                    .map_err(|e| at_err(file, src, sp.span().start, &e))?;
                validate_duration_opt(Some(d)).map_err(|e| at_err(file, src, sp.span().start, &e))?;
                Some(d)
            }
            None => None,
        };

        let parse_ab_idx = || -> Result<(String, String, Option<usize>), String> {
            let (a, b) = if let Some(ref btw) = ev.between {
                if ev.a.is_some() || ev.b.is_some() {
                    return Err(at_err(file, src, btw.span().start, "cannot combine 'between' with 'a'/'b'"));
                }
                let items = btw.get_ref();
                if items.len() != 2 {
                    return Err(at_err(file, src, btw.span().start, "'between' must have exactly 2 node names"));
                }
                (items[0].get_ref().clone(), items[1].get_ref().clone())
            } else {
                let a = ev.a.as_ref().ok_or_else(|| at_err(file, src, ev_start, &format!("action '{act}' requires 'a' and 'b' (or 'between')")))?.get_ref().clone();
                let b = ev.b.as_ref().ok_or_else(|| at_err(file, src, ev_start, &format!("action '{act}' requires 'b' (or 'between')")))?.get_ref().clone();
                (a, b)
            };
            let index = match ev.index {
                Some(ref sp) => {
                    let v = *sp.get_ref();
                    if v < 0 {
                        return Err(at_err(file, src, sp.span().start, &format!("index must be >= 0, got {v}")));
                    }
                    Some(v as usize)
                }
                None => None,
            };
            Ok((a, b, index))
        };

        let parse_dir_opt = || -> Result<LinkDir, String> {
            match ev.dir {
                Some(ref sp) => parse_link_dir(sp.get_ref()).map_err(|e| at_err(file, src, sp.span().start, &e)),
                None => Ok(LinkDir::Both),
            }
        };

        let parse_req_prob = |sp_opt: Option<&Spanned<Scalar>>, fname: &str| -> Result<(f64, usize), String> {
            let sp = sp_opt.ok_or_else(|| at_err(file, src, ev_start, &format!("action '{act}' requires '{fname}'")))?;
            let p = parse_prob(&sp.get_ref().as_str()).map_err(|e| at_err(file, src, sp.span().start, &e))?;
            check_prob_pos(fname, p).map_err(|e| at_err(file, src, sp.span().start, &e))?;
            Ok((p, sp.span().start))
        };

        let action = match act {
            "clear" => ScenarioAction::Clear {},
            "resume" => {
                let m = ev.machine.as_ref().ok_or_else(|| at_err(file, src, ev_start, "action 'resume' requires 'machine'"))?;
                ScenarioAction::Resume { machine: m.get_ref().clone() }
            }
            "restart" => {
                let m = ev.machine.as_ref().ok_or_else(|| at_err(file, src, ev_start, "action 'restart' requires 'machine'"))?;
                ScenarioAction::Restart { machine: m.get_ref().clone() }
            }
            "down" => {
                let (a, b, index) = parse_ab_idx()?;
                ScenarioAction::Fault { spec: FaultSpec::Down { a, b, index }, duration_ns }
            }
            "flap" => {
                let (a, b, index) = parse_ab_idx()?;
                let up_sp = ev.up.as_ref().ok_or_else(|| at_err(file, src, ev_start, "action 'flap' requires 'up'"))?;
                let down_sp = ev.down.as_ref().ok_or_else(|| at_err(file, src, ev_start, "action 'flap' requires 'down'"))?;
                let up_ns = parse_duration(&up_sp.get_ref().as_str()).map_err(|e| at_err(file, src, up_sp.span().start, &e))?;
                let down_ns = parse_duration(&down_sp.get_ref().as_str()).map_err(|e| at_err(file, src, down_sp.span().start, &e))?;
                let spec = FaultSpec::Flap { a, b, index, up_ns, down_ns };
                validate_fault_spec(&spec, duration_ns).map_err(|e| at_err(file, src, up_sp.span().start, &e))?;
                ScenarioAction::Fault { spec, duration_ns }
            }
            "loss" => {
                let (a, b, index) = parse_ab_idx()?;
                let dir = parse_dir_opt()?;
                if ev.p.is_some() && ev.loss.is_some() {
                    return Err(at_err(file, src, ev.loss.as_ref().unwrap().span().start, "cannot specify both 'p' and 'loss'"));
                }
                let p_sp = ev.p.as_ref().or(ev.loss.as_ref());
                let ge_any = ev.p_bad.is_some() || ev.p_good.is_some() || ev.loss_bad.is_some() || ev.loss_good.is_some();
                let model = if ge_any {
                    if let Some(sp) = p_sp {
                        return Err(at_err(file, src, sp.span().start, "cannot mix Bernoulli 'p'/'loss' with Gilbert-Elliott fields"));
                    }
                    let pb = ev.p_bad.as_ref().ok_or_else(|| at_err(file, src, ev_start, "Gilbert-Elliott requires 'p_bad'"))?;
                    let pg = ev.p_good.as_ref().ok_or_else(|| at_err(file, src, ev_start, "Gilbert-Elliott requires 'p_good'"))?;
                    let lb = ev.loss_bad.as_ref().ok_or_else(|| at_err(file, src, ev_start, "Gilbert-Elliott requires 'loss_bad'"))?;
                    LossSpec::GilbertElliott {
                        p_bad: parse_prob(&pb.get_ref().as_str()).map_err(|e| at_err(file, src, pb.span().start, &e))?,
                        p_good: parse_prob(&pg.get_ref().as_str()).map_err(|e| at_err(file, src, pg.span().start, &e))?,
                        loss_bad: parse_prob(&lb.get_ref().as_str()).map_err(|e| at_err(file, src, lb.span().start, &e))?,
                        loss_good: match ev.loss_good {
                            Some(ref lg) => parse_prob(&lg.get_ref().as_str()).map_err(|e| at_err(file, src, lg.span().start, &e))?,
                            None => 0.0,
                        },
                    }
                } else {
                    let (p, _) = parse_req_prob(p_sp, "p")?;
                    LossSpec::Bernoulli { p }
                };
                ScenarioAction::Fault { spec: FaultSpec::Loss { a, b, index, dir, model }, duration_ns }
            }
            "corrupt" => {
                let (a, b, index) = parse_ab_idx()?;
                let dir = parse_dir_opt()?;
                let (p, _) = parse_req_prob(ev.p.as_ref(), "p")?;
                ScenarioAction::Fault { spec: FaultSpec::Corrupt { a, b, index, dir, p }, duration_ns }
            }
            "duplicate" => {
                let (a, b, index) = parse_ab_idx()?;
                let dir = parse_dir_opt()?;
                let (p, _) = parse_req_prob(ev.p.as_ref(), "p")?;
                ScenarioAction::Fault { spec: FaultSpec::Duplicate { a, b, index, dir, p }, duration_ns }
            }
            "reorder" => {
                let (a, b, index) = parse_ab_idx()?;
                let dir = parse_dir_opt()?;
                let (p, _) = parse_req_prob(ev.p.as_ref(), "p")?;
                let (delay_ns, delay_off) = match ev.delay.as_ref() {
                    Some(sp) => (
                        parse_duration(&sp.get_ref().as_str()).map_err(|e| at_err(file, src, sp.span().start, &e))?,
                        sp.span().start,
                    ),
                    None => (10_000_000, ev_start),
                };
                let spec = FaultSpec::Reorder { a, b, index, dir, p, delay_ns };
                validate_fault_spec(&spec, duration_ns).map_err(|e| at_err(file, src, delay_off, &e))?;
                ScenarioAction::Fault { spec, duration_ns }
            }
            "delay" => {
                let (a, b, index) = parse_ab_idx()?;
                let dir = parse_dir_opt()?;
                let delay_sp = ev.delay.as_ref().ok_or_else(|| at_err(file, src, ev_start, "action 'delay' requires 'delay'"))?;
                let add_ns = parse_duration(&delay_sp.get_ref().as_str()).map_err(|e| at_err(file, src, delay_sp.span().start, &e))?;
                let spec = FaultSpec::Delay { a, b, index, dir, add_ns };
                validate_fault_spec(&spec, duration_ns).map_err(|e| at_err(file, src, delay_sp.span().start, &e))?;
                ScenarioAction::Fault { spec, duration_ns }
            }
            "jitter" => {
                let (a, b, index) = parse_ab_idx()?;
                let dir = parse_dir_opt()?;
                let jit_sp = ev.jitter.as_ref().ok_or_else(|| at_err(file, src, ev_start, "action 'jitter' requires 'jitter'"))?;
                let add_ns = parse_duration(&jit_sp.get_ref().as_str()).map_err(|e| at_err(file, src, jit_sp.span().start, &e))?;
                let dist = match ev.dist {
                    Some(ref sp) => Some(parse_jitter_dist(sp.get_ref()).map_err(|e| at_err(file, src, sp.span().start, &e))?),
                    None => None,
                };
                let corr = match ev.corr {
                    Some(ref sp) => Some(parse_corr(&sp.get_ref().as_str()).map_err(|e| at_err(file, src, sp.span().start, &e))?),
                    None => None,
                };
                let spec = FaultSpec::Jitter { a, b, index, dir, add_ns, dist, corr };
                validate_fault_spec(&spec, duration_ns).map_err(|e| at_err(file, src, jit_sp.span().start, &e))?;
                ScenarioAction::Fault { spec, duration_ns }
            }
            "throttle" => {
                let (a, b, index) = parse_ab_idx()?;
                let dir = parse_dir_opt()?;
                if ev.bw.is_some() && ev.bandwidth.is_some() {
                    return Err(at_err(file, src, ev.bandwidth.as_ref().unwrap().span().start, "cannot specify both 'bw' and 'bandwidth'"));
                }
                let bw_sp = ev.bw.as_ref().or(ev.bandwidth.as_ref())
                    .ok_or_else(|| at_err(file, src, ev_start, "action 'throttle' requires 'bw'"))?;
                let bw_opt = parse_rate(&bw_sp.get_ref().as_str()).map_err(|e| at_err(file, src, bw_sp.span().start, &e))?;
                let bw_bps = bw_opt.ok_or_else(|| at_err(file, src, bw_sp.span().start, "throttle rate must be > 0"))?;
                let spec = FaultSpec::Throttle { a, b, index, dir, bw_bps };
                validate_fault_spec(&spec, duration_ns).map_err(|e| at_err(file, src, bw_sp.span().start, &e))?;
                ScenarioAction::Fault { spec, duration_ns }
            }
            "mtu" => {
                let (a, b, index) = parse_ab_idx()?;
                let dir = parse_dir_opt()?;
                let mtu_sp = ev.mtu.as_ref().ok_or_else(|| at_err(file, src, ev_start, "action 'mtu' requires 'mtu'"))?;
                let mtu_val = *mtu_sp.get_ref();
                if !(68..=65535).contains(&mtu_val) {
                    return Err(at_err(file, src, mtu_sp.span().start, &format!("mtu must be in 68..=65535, got {mtu_val}")));
                }
                ScenarioAction::Fault { spec: FaultSpec::Mtu { a, b, index, dir, mtu: mtu_val as usize }, duration_ns }
            }
            "blackhole" => {
                let (a, b, index) = parse_ab_idx()?;
                let dir = parse_dir_opt()?;
                ScenarioAction::Fault { spec: FaultSpec::Blackhole { a, b, index, dir }, duration_ns }
            }
            "partition" => {
                let grps_sp = ev.groups.as_ref().ok_or_else(|| at_err(file, src, ev_start, "action 'partition' requires 'groups'"))?;
                let groups: Vec<Vec<String>> = grps_sp.get_ref().iter().map(|g| g.get_ref().iter().map(|m| m.get_ref().clone()).collect()).collect();
                let spec = FaultSpec::Partition { groups };
                validate_fault_spec(&spec, duration_ns).map_err(|e| at_err(file, src, grps_sp.span().start, &e))?;
                ScenarioAction::Fault { spec, duration_ns }
            }
            "isolate" => {
                let m = ev.machine.as_ref().ok_or_else(|| at_err(file, src, ev_start, "action 'isolate' requires 'machine'"))?;
                ScenarioAction::Fault { spec: FaultSpec::Isolate { machine: m.get_ref().clone() }, duration_ns }
            }
            "pause" => {
                let m = ev.machine.as_ref().ok_or_else(|| at_err(file, src, ev_start, "action 'pause' requires 'machine'"))?;
                ScenarioAction::Fault { spec: FaultSpec::Pause { machine: m.get_ref().clone() }, duration_ns }
            }
            "crash" => {
                let m = ev.machine.as_ref().ok_or_else(|| at_err(file, src, ev_start, "action 'crash' requires 'machine'"))?;
                ScenarioAction::Fault { spec: FaultSpec::Crash { machine: m.get_ref().clone() }, duration_ns }
            }
            "cpu" => {
                let m = ev.machine.as_ref().ok_or_else(|| at_err(file, src, ev_start, "action 'cpu' requires 'machine'"))?;
                if ev.cpu.is_some() && ev.quota.is_some() {
                    return Err(at_err(file, src, ev.quota.as_ref().unwrap().span().start, "cannot specify both 'cpu' and 'quota'"));
                }
                let q_sp = ev.cpu.as_ref().or(ev.quota.as_ref())
                    .ok_or_else(|| at_err(file, src, ev_start, "action 'cpu' requires 'cpu' or 'quota'"))?;
                let parsed = parse_cpu_quota(&q_sp.get_ref().as_str())
                    .map_err(|e| at_err(file, src, q_sp.span().start, &e))?;
                let Some((quota_us, period_us)) = parsed else {
                    return Err(at_err(file, src, q_sp.span().start, "'max' is not valid on fault cpu; use action 'clear'"));
                };
                ScenarioAction::Fault {
                    spec: FaultSpec::Cpu { machine: m.get_ref().clone(), quota_us, period_us },
                    duration_ns,
                }
            }
            "memory" => {
                let m = ev.machine.as_ref().ok_or_else(|| at_err(file, src, ev_start, "action 'memory' requires 'machine'"))?;
                if ev.memory.is_some() && ev.size.is_some() {
                    return Err(at_err(file, src, ev.size.as_ref().unwrap().span().start, "cannot specify both 'memory' and 'size'"));
                }
                let s_sp = ev.memory.as_ref().or(ev.size.as_ref())
                    .ok_or_else(|| at_err(file, src, ev_start, "action 'memory' requires 'memory' or 'size'"))?;
                let parsed = parse_memory_limit(s_sp.get_ref())
                    .map_err(|e| at_err(file, src, s_sp.span().start, &e))?;
                let Some(limit_bytes) = parsed else {
                    return Err(at_err(file, src, s_sp.span().start, "'max' is not valid on fault memory; use action 'clear'"));
                };
                ScenarioAction::Fault {
                    spec: FaultSpec::Memory { machine: m.get_ref().clone(), limit_bytes },
                    duration_ns,
                }
            }
            _ => unreachable!(),
        };

        let out_ev = ScenarioEvent { at_ns, action };
        if let ScenarioAction::Fault { ref spec, duration_ns } = out_ev.action {
            validate_fault_spec(spec, duration_ns).map_err(|e| at_err(file, src, ev_start, &e))?;
        }
        events.push(out_ev);
    }

    validate_scenario_events(&events)?;
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_actions_and_rejects_errors_with_lines() {
        let ok = parse_scenario_str(
            "chaos.toml",
            r#"
name = "all-actions"

[[event]]
at = "0"
action = "down"
between = ["a", "b"]
duration = "100ms"

[[event]]
at = "100ms"
action = "flap"
a = "a"
b = "b"
up = "200us"
down = "150us"
duration = "1s"

[[event]]
at = "200ms"
action = "loss"
a = "a"
b = "b"
dir = "a2b"
p = "5%"

[[event]]
at = "250ms"
action = "loss"
a = "a"
b = "b"
p_bad = "0.02"
p_good = "0.2"
loss_bad = "1.0"
loss_good = "0.01"

[[event]]
at = "300ms"
action = "corrupt"
a = "a"
b = "b"
p = "10%"

[[event]]
at = "310ms"
action = "duplicate"
a = "a"
b = "b"
dir = "b2a"
p = "50%"

[[event]]
at = "320ms"
action = "reorder"
a = "a"
b = "b"
p = "25%"
delay = "30ms"

[[event]]
at = "330ms"
action = "delay"
a = "a"
b = "b"
delay = "20ms"

[[event]]
at = "340ms"
action = "jitter"
a = "a"
b = "b"
jitter = "5ms"
dist = "pareto"
corr = "0.5"

[[event]]
at = "350ms"
action = "throttle"
a = "a"
b = "b"
bw = "20Mbps"

[[event]]
at = "360ms"
action = "mtu"
a = "a"
b = "b"
mtu = 1200

[[event]]
at = "370ms"
action = "blackhole"
a = "a"
b = "b"

[[event]]
at = "400ms"
action = "partition"
groups = [["a"], ["b"]]
duration = "500ms"

[[event]]
at = "500ms"
action = "isolate"
machine = "a"

[[event]]
at = "600ms"
action = "pause"
machine = "a"
duration = "200ms"

[[event]]
at = "900ms"
action = "resume"
machine = "a"

[[event]]
at = "1s"
action = "crash"
machine = "b"

[[event]]
at = "1500ms"
action = "restart"
machine = "b"

[[event]]
at = "2s"
action = "clear"
"#,
        )
        .unwrap();
        assert_eq!(ok.len(), 19);

        // Empty scenario rejected
        let e = parse_scenario_str("empty.toml", "").unwrap_err();
        assert!(e.contains("at least one [[event]]"), "{e}");

        // Unknown top-level / event fields rejected with line numbers
        let e = parse_scenario_str("bad.toml", "foo = 1\n").unwrap_err();
        assert!(e.starts_with("bad.toml:1:"), "{e}");

        let e = parse_scenario_str("bad.toml", "[[event]]\nat = \"0\"\naction = \"clear\"\nbogus = 1\n").unwrap_err();
        assert!(e.starts_with("bad.toml:4:"), "{e}");

        // Extraneous fields per action rejected with line numbers
        let e = parse_scenario_str(
            "bad.toml",
            "[[event]]\nat = \"0\"\naction = \"resume\"\nmachine = \"a\"\nduration = \"1s\"\n",
        )
        .unwrap_err();
        assert!(e.starts_with("bad.toml:5:"), "{e}");

        let e = parse_scenario_str(
            "bad.toml",
            "[[event]]\nat = \"0\"\naction = \"restart\"\nmachine = \"a\"\nduration = \"1s\"\n",
        )
        .unwrap_err();
        assert!(e.starts_with("bad.toml:5:"), "{e}");

        let e = parse_scenario_str(
            "bad.toml",
            "[[event]]\nat = \"0\"\naction = \"clear\"\nduration = \"1s\"\n",
        )
        .unwrap_err();
        assert!(e.starts_with("bad.toml:4:"), "{e}");

        let e = parse_scenario_str(
            "bad.toml",
            "[[event]]\nat = \"0\"\naction = \"down\"\na = \"a\"\nb = \"b\"\ndir = \"a2b\"\n",
        )
        .unwrap_err();
        assert!(e.starts_with("bad.toml:6:"), "{e}");

        let e = parse_scenario_str(
            "bad.toml",
            "[[event]]\nat = \"0\"\naction = \"flap\"\na = \"a\"\nb = \"b\"\nup = \"1ms\"\ndown = \"1ms\"\ndir = \"both\"\n",
        )
        .unwrap_err();
        assert!(e.starts_with("bad.toml:8:"), "{e}");

        let e = parse_scenario_str(
            "bad.toml",
            "[[event]]\nat = \"0\"\naction = \"partition\"\ngroups = [[\"a\"], [\"b\"]]\nmtu = 1200\n",
        )
        .unwrap_err();
        assert!(e.starts_with("bad.toml:5:"), "{e}");

        // Range checks: up/down < 100us, duration == 0, throttle == 0, > MAX_SCENARIO_EVENTS
        assert!(parse_scenario_str(
            "bad.toml",
            "[[event]]\nat = \"0\"\naction = \"flap\"\na = \"a\"\nb = \"b\"\nup = \"50us\"\ndown = \"1ms\"\n",
        ).is_err());
        assert!(parse_scenario_str(
            "bad.toml",
            "[[event]]\nat = \"0\"\naction = \"down\"\na = \"a\"\nb = \"b\"\nduration = \"0\"\n",
        ).is_err());
        assert!(parse_scenario_str(
            "bad.toml",
            "[[event]]\nat = \"0\"\naction = \"throttle\"\na = \"a\"\nb = \"b\"\nbw = \"0\"\n",
        ).is_err());

        // > MAX_SCENARIO_EVENTS
        let mut big = String::new();
        for _ in 0..=MAX_SCENARIO_EVENTS {
            big.push_str("[[event]]\nat = \"0\"\naction = \"clear\"\n");
        }
        assert!(parse_scenario_str("big.toml", &big).is_err());

        // Default reorder delay (10ms) and between+a conflict
        let def_re = parse_scenario_str(
            "re.toml",
            "[[event]]\nat = \"0\"\naction = \"reorder\"\nbetween = [\"a\", \"b\"]\np = \"20%\"\n",
        )
        .unwrap();
        assert!(matches!(
            def_re[0].action,
            ScenarioAction::Fault { spec: FaultSpec::Reorder { delay_ns: 10_000_000, .. }, .. }
        ));
        assert!(parse_scenario_str(
            "bad.toml",
            "[[event]]\nat = \"0\"\naction = \"down\"\nbetween = [\"a\", \"b\"]\na = \"a\"\n",
        )
        .is_err());

        // Wire-IR validation
        assert!(validate_scenario_events(&[]).is_err());
        assert!(validate_fault_spec(&FaultSpec::Corrupt { a: "a".into(), b: "b".into(), index: None, dir: LinkDir::Both, p: 0.0 }, None).is_err());
        assert!(validate_fault_spec(&FaultSpec::Throttle { a: "a".into(), b: "b".into(), index: None, dir: LinkDir::Both, bw_bps: 0 }, None).is_err());
        assert!(validate_fault_spec(&FaultSpec::Mtu { a: "a".into(), b: "b".into(), index: None, dir: LinkDir::Both, mtu: 67 }, None).is_err());
        assert!(validate_fault_spec(&FaultSpec::Partition { groups: vec![vec!["a".into()], vec!["a".into()]] }, None).is_err());
        assert!(validate_fault_spec(&FaultSpec::Partition { groups: vec![vec!["a".into()]] }, None).is_err());
        assert!(validate_fault_spec(&FaultSpec::Jitter { a: "a".into(), b: "b".into(), index: None, dir: LinkDir::Both, add_ns: 1, dist: None, corr: Some(1.0) }, None).is_err());
        assert!(validate_fault_spec(&FaultSpec::Cpu { machine: "a".into(), quota_us: 999, period_us: 100_000 }, None).is_err());
        assert!(validate_fault_spec(&FaultSpec::Cpu { machine: "a".into(), quota_us: 50_000, period_us: 50_000 }, None).is_err());
        assert!(validate_fault_spec(&FaultSpec::Memory { machine: "a".into(), limit_bytes: 1024 }, None).is_err());

        let cpu_mem = parse_scenario_str(
            "cm.toml",
            "[[event]]\nat = \"1s\"\naction = \"cpu\"\nmachine = \"a\"\nquota = \"25%\"\nduration = \"2s\"\n[[event]]\nat = \"2s\"\naction = \"memory\"\nmachine = \"a\"\nsize = \"32MiB\"\n",
        )
        .unwrap();
        assert!(matches!(
            cpu_mem[0].action,
            ScenarioAction::Fault {
                spec: FaultSpec::Cpu { quota_us: 25_000, period_us: 100_000, .. },
                duration_ns: Some(2_000_000_000),
                ..
            }
        ));
        assert!(matches!(
            cpu_mem[1].action,
            ScenarioAction::Fault {
                spec: FaultSpec::Memory { limit_bytes: 33_554_432, .. },
                duration_ns: None,
                ..
            }
        ));
        assert!(parse_scenario_str(
            "badmax.toml",
            "[[event]]\nat = \"0\"\naction = \"cpu\"\nmachine = \"a\"\nquota = \"max\"\n",
        ).is_err());
    }
}
