// Kernel counters only. No shell, process list, mounts or environment in the payload.
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct Resources {
    uptime_seconds: Option<u64>,
    memory_percent: Option<u64>,
    disk_percent: Option<u64>,
    load_per_cpu: Option<f64>,
    required_tcp: Option<&'static str>,
}

fn usage(total: u64, free: u64) -> Option<u64> {
    total.checked_sub(free)?.checked_mul(100)?.checked_div(total)
}

fn memory(input: &str) -> Option<u64> {
    let field = |key| input.lines().find(|line| line.starts_with(key))?
        .split_whitespace().nth(1)?.parse::<u64>().ok();
    usage(field("MemTotal:" )?, field("MemAvailable:")?)
}

fn root_disk() -> Option<u64> {
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: static, nul-terminated path and a valid destination, read only on success.
    let stat = unsafe {
        if libc::statvfs(c"/".as_ptr(), stat.as_mut_ptr()) != 0 { return None; }
        stat.assume_init()
    };
    usage(stat.f_blocks as u64, stat.f_bavail as u64)
}

// Operator-configured local listeners. Never dial an address or report ports.
fn listener_health(required: &str, tables: &[String]) -> Option<&'static str> {
    if required.trim().is_empty() { return None; }
    let mut missing = false;
    for raw in required.split(',') {
        let port = match raw.trim().parse::<u16>() {
            Ok(p) if p != 0 => p,
            _ => return Some("unknown"),
        };
        let found = tables.iter().flat_map(|table| table.lines()).any(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            let local = fields.get(1).and_then(|a| a.rsplit_once(':'))
                .and_then(|(_, p)| u16::from_str_radix(p, 16).ok());
            local == Some(port) && fields.get(3).copied() == Some("0A")
        });
        missing |= !found;
    }
    Some(if tables.is_empty() { "unknown" } else if missing { "missing" } else { "listening" })
}

fn required_tcp() -> Option<&'static str> {
    let ports = std::env::var("SIFI_REQUIRED_TCP_PORTS").ok()?;
    let tables: Vec<_> = ["/proc/net/tcp", "/proc/net/tcp6"].iter()
        .filter_map(|path| std::fs::read_to_string(path).ok()).collect();
    listener_health(&ports, &tables)
}

#[test]
fn required_listeners_are_passive_and_distinguish_unknown() {
    let table = ["0: 0100007F:0016 00000000:0000 0A\n1: 0100007F:0050 00000000:0000 01".to_string()];
    assert_eq!(listener_health("22", &table), Some("listening"));
    assert_eq!(listener_health("22,80", &table), Some("missing"));
    assert_eq!(listener_health("22", &[]), Some("unknown"));
    assert_eq!(listener_health("", &table), None);
}

pub fn sample() -> Resources {
    let first = |path| std::fs::read_to_string(path).ok()?.split_whitespace()
        .next()?.parse::<f64>().ok().filter(|v| v.is_finite() && *v >= 0.);
    Resources {
        required_tcp: required_tcp(),
        uptime_seconds: first("/proc/uptime").map(|v| v as u64),
        memory_percent: memory(&std::fs::read_to_string("/proc/meminfo").unwrap_or_default()),
        disk_percent: root_disk(),
        load_per_cpu: first("/proc/loadavg").zip(std::thread::available_parallelism().ok())
            .map(|(load, cpus)| (100. * load / cpus.get() as f64).round() / 100.),
    }
}

#[test]
fn missing_counters_are_not_healthy_zeroes() {
    assert_eq!(memory("MemTotal: 100 kB\nMemAvailable: 4 kB"), Some(96));
    assert_eq!(memory("MemFree: 1"), None);
    assert_eq!(usage(0, 0), None);
    assert_eq!(usage(10, 11), None);
}
