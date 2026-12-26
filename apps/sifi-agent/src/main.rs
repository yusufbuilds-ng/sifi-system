use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_ENV_PATH: &str = "/etc/sifi-agent/agent.env";
const DEFAULT_CREDENTIALS: &str = "/etc/sifi/credentials.json";
const DEFAULT_PROBE_PATH: &str = "/var/lib/sifi-agent/probe.json";
const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

const DEFAULT_UNIT_ALLOWLIST: &[&str] = &[
    "sifi.service",
    "sifi-agent.service",
    "docker.service",
    "containerd.service",
    "ssh.service",
    "nginx.service",
    "postgresql.service",
    "cron.service",
];

const DEFAULT_EXPECTED_LISTENERS: &[&str] = &["22", "80", "443"];
const SENSITIVE_LISTENER_PORTS: &[&str] = &[
    "2375", "2376", "3306", "5432", "6379", "8080", "8000", "9000", "9200", "9300", "11211", "2181", "27017",
];
const KNOWN_SUID_BINARIES: &[&str] = &[
    "at", "chfn", "chsh", "crontab", "dotlockfile", "gpasswd", "login", "mount", "newgrp", "passwd", "ping",
    "ping6", "pkexec", "ssh-keysign", "su", "sudo", "umount", "Xorg", "xlock",
];
const EOL_KERNEL_PREFIXES: &[&str] = &["2.6.", "3.10.", "4.4.", "4.15.", "5.4."];
const MAX_SECURITY_FINDINGS: usize = 30;
const MAX_EVIDENCE_ITEMS: usize = 12;
const MAX_EVIDENCE_CHARS: usize = 240;

#[derive(Parser, Debug)]
#[command(name = "sifi-agent", bin_name = "sifi-agent", version, about = "Sifi multi-host agent (Linux/Unix)")]
struct Cli {
    #[arg(long, default_value = DEFAULT_ENV_PATH)]
    env_file: PathBuf,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Collect a local capability probe (no env/secret dumps)
    Probe {
        #[arg(long)]
        pretty: bool,
        /// Atomically write probe JSON to this path
        #[arg(long)]
        write: Option<PathBuf>,
        /// Expected listening ports (repeatable or comma-separated; overrides SIFI_EXPECTED_LISTENERS)
        #[arg(long = "expected-listeners")]
        expected_listeners: Vec<String>,
    },
    /// Enroll this host with a tenant enrollment token
    Enroll {
        /// Base URL of the Sifi Node BFF ingress/API origin
        #[arg(long = "server", alias = "api-url")]
        server: Option<String>,
        /// Enrollment token (or SIFI_ENROLL_TOKEN env; hidden prompt otherwise)
        #[arg(long)]
        token: Option<String>,
        /// Path for the per-host lease file (default /etc/sifi-agent/agent.env)
        #[arg(long, alias = "env-out")]
        env_out: Option<PathBuf>,
        /// Legacy credentials.json output alias
        #[arg(long)]
        credentials_out: Option<PathBuf>,
        /// Path for atomic probe.json output
        #[arg(long)]
        probe_out: Option<PathBuf>,
        /// Additional allowlisted systemd units (repeatable or comma-separated)
        #[arg(long = "allowlist")]
        allowlist: Vec<String>,
        /// Skip the immediate heartbeat after enrollment
        #[arg(long)]
        no_heartbeat: bool,
        /// Expected listening ports (repeatable or comma-separated)
        #[arg(long = "expected-listeners")]
        expected_listeners: Vec<String>,
    },
    /// Show local enrollment status (no secret values)
    Status,
    /// Run heartbeat loop and send probe diffs
    Run {
        #[arg(long, default_value_t = 60)]
        heartbeat_seconds: u64,
        #[arg(long)]
        once: bool,
    },
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct Lease {
    api_url: String,
    tenant_id: String,
    host_id: String,
    host_uid: String,
    host_secret: String,
    #[serde(default = "default_probe_path")]
    probe_path: String,
    #[serde(default)]
    enrollment_key_id: Option<String>,
    #[serde(default)]
    revoked_reason: Option<String>,
}

fn default_probe_path() -> String {
    DEFAULT_PROBE_PATH.to_string()
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct LegacyCredentials {
    api_url: String,
    tenant_id: String,
    host_id: String,
    host_uid: String,
    host_secret: String,
}

#[derive(Debug, Serialize)]
struct ProbeReport {
    schema_version: u32,
    collected_at_unix: u64,
    host_uid: String,
    hostname: String,
    os_name: String,
    os_version: String,
    agent_version: String,
    os: OsProbe,
    init: String,
    pkg_manager: String,
    identity: IdentityProbe,
    systemd: SystemdProbe,
    docker: DockerProbe,
    capabilities: CapabilityProbe,
    security: SecurityAudit,
}

#[derive(Debug, Serialize)]
struct OsProbe {
    id: String,
    id_like: String,
    version_id: String,
    name: String,
    pretty_name: String,
    arch: String,
    kernel: String,
}

#[derive(Debug, Serialize)]
struct IdentityProbe {
    uid: u32,
    gid: u32,
    euid: u32,
    egid: u32,
    username: String,
    groups: Vec<String>,
}

#[derive(Debug, Serialize)]
struct UnitState {
    unit: String,
    active: String,
}

#[derive(Debug, Serialize)]
struct SystemdProbe {
    available: bool,
    allowlisted_units: Vec<UnitState>,
    running_units: Vec<String>,
    failed_units: Vec<String>,
}

#[derive(Debug, Serialize)]
struct DockerProbe {
    socket_present: bool,
    socket_path: String,
    docker_socket_accessible: bool,
    containers: Vec<String>,
}

#[derive(Debug, Serialize)]
struct CapabilityProbe {
    can_read: Vec<String>,
    cannot_access: Vec<String>,
}

#[derive(Debug, Serialize)]
struct SecurityAudit {
    schema_version: u32,
    posture: String,
    listeners: Vec<String>,
    firewall: String,
    package_versions: Vec<String>,
    findings: Vec<SecurityFinding>,
    self_healing: SelfHealingStatus,
}

#[derive(Debug, Serialize, Clone)]
struct SecurityFinding {
    id: String,
    category: String,
    severity: String,
    title: String,
    evidence: Vec<String>,
    remediation: String,
    remediation_status: String,
}

#[derive(Debug, Serialize)]
struct SelfHealingStatus {
    enabled: bool,
    mode: String,
    allowlist: Vec<String>,
    cooldown_seconds: u64,
    breach_gate: String,
    actions: Vec<String>,
}

#[derive(Debug, Clone)]
struct SecurityConfig {
    expected_listeners: BTreeSet<String>,
    expected_os_id: Option<String>,
    expected_os_version: Option<String>,
    expected_kernel_prefix: Option<String>,
    self_heal_enabled: bool,
    self_heal_allowlist: BTreeSet<String>,
    self_heal_cooldown_seconds: u64,
    breach_gate: String,
}

#[derive(Debug, Deserialize)]
struct EnrollResponse {
    ok: Option<bool>,
    tenant_id: Option<String>,
    host_id: Option<String>,
    host_uid: Option<String>,
    host_secret: Option<String>,
    enrollment_key_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ApiErrorResponse {
    error: Option<String>,
    message: Option<String>,
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

fn read_to_string(path: &str) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

fn host_uid() -> String {
    for p in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
        if let Some(v) = read_to_string(p) {
            if !v.is_empty() {
                return v;
            }
        }
    }
    let host = gethostname::gethostname().to_string_lossy().to_string();
    format!("fallback-{}-{}", host, unsafe { libc::geteuid() })
}

fn os_probe() -> (OsProbe, String, String) {
    let mut id = "linux".to_string();
    let mut id_like = String::new();
    let mut version_id = "unknown".to_string();
    let mut name = "Linux".to_string();
    let mut pretty_name = "Linux".to_string();
    let mut version = "unknown".to_string();
    if let Ok(content) = fs::read_to_string("/etc/os-release") {
        for line in content.lines() {
            let Some((k, v)) = line.split_once('=') else { continue };
            let v = v.trim().trim_matches('"').trim_matches('\'');
            match k {
                "ID" => id = v.to_string(),
                "ID_LIKE" => id_like = v.to_string(),
                "VERSION_ID" => version_id = v.to_string(),
                "VERSION" => version = v.to_string(),
                "NAME" => name = v.to_string(),
                "PRETTY_NAME" => pretty_name = v.to_string(),
                _ => {}
            }
        }
    }
    if version_id == "unknown" && version != "unknown" {
        version_id = version;
    }
    let kernel = read_to_string("/proc/sys/kernel/osrelease").unwrap_or_else(|| "unknown".to_string());
    let os = OsProbe {
        id,
        id_like,
        version_id: version_id.clone(),
        name: name.clone(),
        pretty_name,
        arch: std::env::consts::ARCH.to_string(),
        kernel,
    };
    (os, name, version_id)
}

fn detect_init() -> String {
    let comm = read_to_string("/proc/1/comm").unwrap_or_default().to_lowercase();
    if comm.contains("systemd") {
        "systemd".to_string()
    } else if comm.contains("openrc") {
        "openrc".to_string()
    } else if comm.contains("runit") {
        "runit".to_string()
    } else if comm.is_empty() {
        "unknown".to_string()
    } else {
        comm
    }
}

fn detect_pkg_manager() -> String {
    for (cmd, name) in [
        ("/usr/bin/apt-get", "apt"),
        ("/usr/bin/dnf", "dnf"),
        ("/usr/bin/yum", "yum"),
        ("/usr/bin/apk", "apk"),
        ("/usr/bin/pacman", "pacman"),
        ("/usr/bin/zypper", "zypper"),
    ] {
        if Path::new(cmd).exists() {
            return name.to_string();
        }
    }
    "unknown".to_string()
}

fn username() -> String {
    unsafe {
        let uid = libc::geteuid();
        let pw = libc::getpwuid(uid);
        if !pw.is_null() {
            let c = std::ffi::CStr::from_ptr((*pw).pw_name);
            return c.to_string_lossy().to_string();
        }
    }
    format!("uid:{}", unsafe { libc::geteuid() })
}

fn groups() -> Vec<String> {
    let mut gids: Vec<libc::gid_t> = vec![0; 64];
    let ngroups: libc::c_int = gids.len() as libc::c_int;
    let ok = unsafe { libc::getgroups(ngroups, gids.as_mut_ptr()) };
    let mut out = Vec::new();
    if ok >= 0 {
        gids.truncate(ok as usize);
        for gid in gids {
            unsafe {
                let gr = libc::getgrgid(gid);
                if !gr.is_null() {
                    let c = std::ffi::CStr::from_ptr((*gr).gr_name);
                    out.push(c.to_string_lossy().to_string());
                    continue;
                }
            }
            out.push(format!("gid:{gid}"));
        }
    }
    out.sort();
    out.dedup();
    out
}

fn cmd_lines(program: &str, args: &[&str], limit: usize) -> Vec<String> {
    let out = match Command::new(program).args(args).output() {
        Ok(o) if o.status.success() => o.stdout,
        _ => return Vec::new(),
    };
    String::from_utf8_lossy(&out)
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .take(limit)
        .collect()
}

fn parse_allowlist(extra: &[String]) -> Vec<String> {
    let mut units: BTreeSet<String> = DEFAULT_UNIT_ALLOWLIST.iter().map(|s| s.to_string()).collect();
    for entry in extra {
        for part in entry.split(',') {
            let unit = part.trim();
            if unit.len() > 128 || unit.is_empty() {
                continue;
            }
            if unit.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' || c == '@') {
                units.insert(unit.to_string());
            }
            if units.len() >= 50 {
                break;
            }
        }
    }
    units.into_iter().collect()
}

fn systemd_probe(allowlist: &[String]) -> SystemdProbe {
    let available = Command::new("systemctl")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !available {
        return SystemdProbe {
            available: false,
            allowlisted_units: vec![],
            running_units: vec![],
            failed_units: vec![],
        };
    }
    let allowlisted_units = allowlist
        .iter()
        .map(|unit| UnitState {
            unit: unit.clone(),
            active: cmd_lines("systemctl", &["is-active", "--quiet", unit], 1)
                .first()
                .cloned()
                .unwrap_or_else(|| "inactive".to_string()),
        })
        .collect();
    let allowed: BTreeSet<&str> = allowlist.iter().map(|s| s.as_str()).collect();
    let running_units = cmd_lines(
        "systemctl",
        &["list-units", "--type=service", "--state=running", "--no-pager", "--no-legend", "--plain"],
        200,
    )
    .into_iter()
    .filter_map(|l| l.split_whitespace().next().map(|s| s.to_string()))
    .filter(|u| allowed.contains(u.as_str()))
    .collect();
    let failed_units = cmd_lines(
        "systemctl",
        &["list-units", "--type=service", "--state=failed", "--no-pager", "--no-legend", "--plain"],
        200,
    )
    .into_iter()
    .filter_map(|l| l.split_whitespace().next().map(|s| s.to_string()))
    .filter(|u| allowed.contains(u.as_str()))
    .collect();
    SystemdProbe {
        available: true,
        allowlisted_units,
        running_units,
        failed_units,
    }
}

fn docker_probe() -> DockerProbe {
    let socket_path = "/var/run/docker.sock".to_string();
    let p = Path::new(&socket_path);
    let socket_present = p.exists();
    let docker_socket_accessible = fs::metadata(p)
        .map(|m| {
            let mode = m.permissions().mode();
            let euid = unsafe { libc::geteuid() };
            if euid == 0 {
                return true;
            }
            if mode & 0o006 == 0o006 {
                return true;
            }
            std::ffi::CString::new(socket_path.clone())
                .map(|c| unsafe { libc::access(c.as_ptr(), libc::R_OK | libc::W_OK) == 0 })
                .unwrap_or(false)
        })
        .unwrap_or(false);
    let containers = if docker_socket_accessible {
        cmd_lines("docker", &["ps", "--format", "{{.Names}}"], 50)
    } else {
        vec![]
    };
    DockerProbe {
        socket_present,
        socket_path,
        docker_socket_accessible,
        containers,
    }
}

fn capability_probe() -> CapabilityProbe {
    let candidates = [
        "/etc/os-release",
        "/etc/hostname",
        "/proc/loadavg",
        "/proc/uptime",
        "/proc/meminfo",
        "/proc/cpuinfo",
        "/var/run/docker.sock",
        "/etc/sifi-agent",
        "/etc/sifi-agent/agent.env",
    ];
    let mut can_read = Vec::new();
    let mut cannot_access = Vec::new();
    for p in candidates {
        let path = Path::new(p);
        let ok = if p == "/var/run/docker.sock" {
            std::ffi::CString::new(p)
                .map(|c| unsafe { libc::access(c.as_ptr(), libc::R_OK) == 0 })
                .unwrap_or(false)
        } else {
            fs::metadata(path).is_ok()
        };
        if ok {
            can_read.push(p.to_string());
        } else {
            cannot_access.push(p.to_string());
        }
    }
    let can_read: BTreeSet<_> = can_read.into_iter().collect();
    let cannot_access: BTreeSet<_> = cannot_access.into_iter().collect();
    CapabilityProbe {
        can_read: can_read.into_iter().collect(),
        cannot_access: cannot_access.into_iter().collect(),
    }
}

static LAST_HEAL: Mutex<Option<HashMap<String, u64>>> = Mutex::new(None);

fn redact_evidence(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    for needle in [
        "token=", "token:", "secret=", "secret:", "password=", "password:",
        "api_key=", "api-key=", "apikey=", "authorization:", "bearer ",
    ] {
        if lower.contains(needle) {
            return "<redacted>".to_string();
        }
    }
    let mut out = input.to_string();
    for prefix in ["sifi_tok_", "sifi_host_", "sifi_enroll_"] {
        while let Some(pos) = out.find(prefix) {
            let start = pos + prefix.len();
            let end = out[start..]
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
                .map(|i| start + i)
                .unwrap_or(out.len());
            out.replace_range(pos..end, "<redacted>");
        }
    }
    out.replace('\n', " ").replace('\r', " ").trim().chars().take(MAX_EVIDENCE_CHARS).collect()
}

fn bound_evidence(items: Vec<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    items
        .into_iter()
        .map(|s| redact_evidence(&s))
        .filter(|s| !s.is_empty() && seen.insert(s.clone()))
        .take(MAX_EVIDENCE_ITEMS)
        .collect()
}

fn parse_csv_list(values: &[String]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for entry in values {
        for part in entry.split(',') {
            let v = part.trim();
            if !v.is_empty() && v.len() <= 128 {
                out.insert(v.to_string());
            }
        }
    }
    out
}

fn env_csv(name: &str) -> BTreeSet<String> {
    std::env::var(name)
        .map(|v| parse_csv_list(&[v]))
        .unwrap_or_default()
}

fn security_config(cli_listeners: &[String]) -> SecurityConfig {
    let expected_listeners = if cli_listeners.is_empty() {
        let from_env = env_csv("SIFI_EXPECTED_LISTENERS");
        if from_env.is_empty() {
            DEFAULT_EXPECTED_LISTENERS.iter().map(|s| s.to_string()).collect()
        } else {
            from_env
        }
    } else {
        parse_csv_list(cli_listeners)
    };
    let self_heal_allowlist: BTreeSet<String> = env_csv("SIFI_SELF_HEAL_ALLOWLIST")
        .into_iter()
        .filter(|unit| unit.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' || c == '@'))
        .collect();
    let self_heal_cooldown_seconds = std::env::var("SIFI_SELF_HEAL_COOLDOWN_SECONDS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(900)
        .clamp(60, 86400);
    SecurityConfig {
        expected_listeners,
        expected_os_id: std::env::var("SIFI_EXPECTED_OS_ID").ok().filter(|v| !v.trim().is_empty()),
        expected_os_version: std::env::var("SIFI_EXPECTED_OS_VERSION").ok().filter(|v| !v.trim().is_empty()),
        expected_kernel_prefix: std::env::var("SIFI_EXPECTED_KERNEL_PREFIX").ok().filter(|v| !v.trim().is_empty()),
        self_heal_enabled: std::env::var("SIFI_SELF_HEAL_ENABLED").as_deref() == Ok("true"),
        self_heal_allowlist,
        self_heal_cooldown_seconds,
        breach_gate: std::env::var("SIFI_BREACH_GATE").unwrap_or_else(|_| "quarantine_on_high".to_string()),
    }
}

fn finding(
    id: &str,
    category: &str,
    severity: &str,
    title: &str,
    evidence: Vec<String>,
    remediation: &str,
    remediation_status: &str,
) -> SecurityFinding {
    SecurityFinding {
        id: id.to_string(),
        category: category.to_string(),
        severity: severity.to_string(),
        title: title.to_string(),
        evidence: bound_evidence(evidence),
        remediation: remediation.to_string(),
        remediation_status: remediation_status.to_string(),
    }
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    }
}

fn port_name(port: u16) -> &'static str {
    match port {
        22 => "ssh",
        80 => "http",
        443 => "https",
        2375 => "docker-api",
        2376 => "docker-api-tls",
        3306 => "mysql",
        5432 => "postgresql",
        6379 => "redis",
        8080 => "http-alt",
        8000 => "http-alt",
        9000 => "app-service",
        9200 | 9300 => "elasticsearch",
        11211 => "memcached",
        2181 => "zookeeper",
        27017 => "mongodb",
        _ => "unknown",
    }
}

fn parse_ipv4_listen(hex: &str) -> Option<(String, u16)> {
    let (ip_hex, port_hex) = hex.split_once(':')?;
    if ip_hex.len() != 8 { return None; }
    let ip = u32::from_str_radix(ip_hex, 16).ok()?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let addr = if ip == 0 {
        "0.0.0.0".to_string()
    } else {
        format!("{}.{}.{}.{}", ip & 0xff, (ip >> 8) & 0xff, (ip >> 16) & 0xff, (ip >> 24) & 0xff)
    };
    Some((addr, port))
}

fn parse_ipv6_listen(hex: &str) -> Option<(String, u16)> {
    let (ip_hex, port_hex) = hex.split_once(':')?;
    if ip_hex.len() != 32 { return None; }
    let mut words = [0u16; 4];
    for i in 0..4 {
        let w = u32::from_str_radix(&ip_hex[i * 8..i * 8 + 8], 16).ok()?;
        let hi = ((w >> 16) & 0xffff) as u16;
        let lo = (w & 0xffff) as u16;
        if i == 0 { words[0] = hi.swap_bytes(); words[1] = lo.swap_bytes(); }
        else if i == 1 { words[2] = hi.swap_bytes(); words[3] = lo.swap_bytes(); }
    }
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let all_zero = words.iter().all(|w| *w == 0);
    let addr = if all_zero {
        "::".to_string()
    } else {
        format!("{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}",
            words[0], words[1], words[2], words[3], words[2], words[3], words[0], words[1])
    };
    Some((addr, port))
}

fn listening_sockets() -> Vec<(String, u16)> {
    let mut out = Vec::new();
    for (path, v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        if let Ok(content) = fs::read_to_string(path) {
            for line in content.lines().skip(1) {
                let fields: Vec<&str> = line.split_whitespace().collect();
                if fields.len() < 4 || fields[3] != "0A" { continue; }
                let parsed = if v6 { parse_ipv6_listen(fields[1]) } else { parse_ipv4_listen(fields[1]) };
                if let Some(pair) = parsed { out.push(pair); }
            }
        }
    }
    out.sort();
    out.dedup();
    out.truncate(50);
    out
}

fn firewall_posture() -> (String, Vec<String>) {
    let mut evidence = Vec::new();
    let ufw = cmd_lines("ufw", &["status"], 5).join(" | ");
    if ufw.to_ascii_lowercase().contains("status: active") {
        return ("active".to_string(), vec!["ufw: active".to_string()]);
    }
    if ufw.to_ascii_lowercase().contains("status: inactive") {
        evidence.push("ufw: inactive".to_string());
    }
    if !cmd_lines("nft", &["list", "ruleset"], 5).is_empty() {
        return ("active".to_string(), vec!["nftables: ruleset present".to_string()]);
    }
    let iptables = cmd_lines("iptables", &["-S"], 30);
    if iptables.iter().any(|l| l.contains("-P INPUT DROP")) || iptables.len() > 3 {
        return ("active".to_string(), vec!["iptables: filtering rules present".to_string()]);
    }
    if cmd_lines("pfctl", &["-s", "info"], 5).iter().any(|l| l.to_ascii_lowercase().contains("enabled: yes")) {
        return ("active".to_string(), vec!["pf: enabled".to_string()]);
    }
    if cmd_lines("firewall-cmd", &["--state"], 2).iter().any(|l| l == "running") {
        return ("active".to_string(), vec!["firewalld: running".to_string()]);
    }
    ("inactive".to_string(), evidence)
}

fn ssh_config_values() -> HashMap<String, String> {
    let mut values = HashMap::new();
    let mut paths = vec![PathBuf::from("/etc/ssh/sshd_config")];
    if let Ok(entries) = fs::read_dir("/etc/ssh/sshd_config.d") {
        let mut extras: Vec<_> = entries.filter_map(|e| e.ok()).map(|e| e.path()).take(20).collect();
        extras.sort();
        paths.extend(extras);
    }
    for path in paths {
        let Ok(content) = fs::read_to_string(&path) else { continue };
        for line in content.lines().take(400) {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') { continue; }
            let Some((k, v)) = line.split_once(char::is_whitespace) else { continue };
            let key = k.to_ascii_lowercase();
            if matches!(key.as_str(), "permitrootlogin" | "passwordauthentication" | "pubkeyauthentication" | "port") {
                values.insert(key, v.trim().split_whitespace().next().unwrap_or("").to_string());
            }
        }
    }
    values
}

fn auth_failure_count() -> usize {
    for path in ["/var/log/auth.log", "/var/log/secure"] {
        if let Ok(content) = fs::read_to_string(path) {
            return content
                .lines()
                .rev()
                .take(200)
                .filter(|l| {
                    let lower = l.to_ascii_lowercase();
                    lower.contains("failed password") || lower.contains("invalid user") || lower.contains("authentication failure")
                })
                .count();
        }
    }
    0
}

fn suid_sgid_anomalies() -> Vec<String> {
    let mut anomalies = Vec::new();
    let mut scanned = 0usize;
    for dir in ["/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin"] {
        let Ok(entries) = fs::read_dir(dir) else { continue };
        for entry in entries.filter_map(|e| e.ok()).take(500) {
            scanned += 1;
            if scanned > 2000 { break; }
            let Ok(meta) = entry.metadata() else { continue };
            let mode = meta.permissions().mode();
            if mode & 0o6000 == 0 { continue; }
            let name = entry.file_name().to_string_lossy().to_string();
            if KNOWN_SUID_BINARIES.contains(&name.as_str()) { continue; }
            anomalies.push(format!("{} (mode {:o})", entry.path().display(), mode & 0o7777));
            if anomalies.len() >= MAX_EVIDENCE_ITEMS { return anomalies; }
        }
    }
    anomalies
}

fn world_writable_paths() -> Vec<String> {
    let mut bad = Vec::new();
    for p in [
        "/etc/sifi-agent",
        "/etc/sifi-agent/agent.env",
        "/etc/sifi",
        "/etc/ssh/sshd_config",
        "/etc/systemd/system",
        "/var/lib/sifi-agent",
        "/etc/sudoers.d",
    ] {
        if let Ok(meta) = fs::metadata(p) {
            if meta.permissions().mode() & 0o002 != 0 {
                bad.push(format!("{p} (mode {:o})", meta.permissions().mode() & 0o777));
            }
        }
    }
    bad
}

fn package_versions(pkg_manager: &str) -> Vec<String> {
    if pkg_manager == "apt" {
        return cmd_lines(
            "dpkg-query",
            &["-W", "-f=${binary:Package}=${Version}\n", "openssh-server", "openssl", "sudo"],
            10,
        );
    }
    if pkg_manager == "apk" {
        return cmd_lines("apk", &["info", "-e", "openssh", "openssl", "sudo"], 10);
    }
    if pkg_manager == "dnf" || pkg_manager == "yum" || pkg_manager == "zypper" {
        return cmd_lines("rpm", &["-q", "--qf", "%{NAME}=%{VERSION}\n", "openssh-server", "openssl", "sudo"], 10);
    }
    Vec::new()
}

fn known_vulnerable_indicators(versions: &[String]) -> Vec<SecurityFinding> {
    let mut legacy_tls = Vec::new();
    let mut legacy_ssh = Vec::new();
    let mut legacy_sudo = Vec::new();
    for entry in versions {
        let lower = entry.to_ascii_lowercase();
        if let Some(ver) = lower.strip_prefix("openssl=") {
            if ver.starts_with("0.9.") || ver.starts_with("1.0.") || ver.starts_with("1.1.0") || ver.starts_with("1.1.1") {
                legacy_tls.push(entry.clone());
            }
        } else if lower.starts_with("openssh-server=") || lower.starts_with("openssh=") {
            let ver = lower.split('=').nth(1).unwrap_or("");
            if ver.starts_with("6.") || ver.starts_with("7.") {
                legacy_ssh.push(entry.clone());
            }
        } else if let Some(ver) = lower.strip_prefix("sudo=") {
            if ver.starts_with("1.8.") {
                legacy_sudo.push(entry.clone());
            }
        }
    }
    let mut out = Vec::new();
    if !legacy_tls.is_empty() {
        out.push(finding(
            "legacy_openssl_indicator", "drift", "high",
            "Legacy/unsupported OpenSSL line detected",
            legacy_tls,
            "Verify vendor security backports and upgrade to a supported OpenSSL release.",
            "manual",
        ));
    }
    if !legacy_ssh.is_empty() {
        out.push(finding(
            "legacy_openssh_indicator", "drift", "medium",
            "Legacy OpenSSH line detected",
            legacy_ssh,
            "Verify vendor advisories and upgrade OpenSSH to a supported release.",
            "manual",
        ));
    }
    if !legacy_sudo.is_empty() {
        out.push(finding(
            "legacy_sudo_indicator", "drift", "medium",
            "Legacy sudo line detected",
            legacy_sudo,
            "Check vendor advisories for sudo privilege-escalation fixes and upgrade.",
            "manual",
        ));
    }
    out
}

fn collect_security_audit(
    cfg: &SecurityConfig,
    os: &OsProbe,
    systemd: &SystemdProbe,
    docker: &DockerProbe,
    pkg_manager: &str,
) -> SecurityAudit {
    let mut findings: Vec<SecurityFinding> = Vec::new();

    let listeners = listening_sockets();
    let mut unexpected = Vec::new();
    let mut sensitive = Vec::new();
    for (addr, port) in &listeners {
        let port_s = port.to_string();
        let wildcard = addr == "0.0.0.0" || addr == "::" || addr == "*";
        let label = format!("{addr}:{port} ({})", port_name(*port));
        if wildcard && SENSITIVE_LISTENER_PORTS.contains(&port_s.as_str()) && !cfg.expected_listeners.contains(&port_s) {
            sensitive.push(label);
        } else if wildcard && !cfg.expected_listeners.contains(&port_s) {
            unexpected.push(label);
        }
    }
    if !sensitive.is_empty() {
        findings.push(finding(
            "sensitive_wildcard_listener", "exposure", "high",
            "Sensitive service bound to wildcard address",
            sensitive,
            "Bind the service to a loopback or private interface, or restrict it with a host firewall.",
            "manual",
        ));
    }
    if !unexpected.is_empty() {
        findings.push(finding(
            "unexpected_wildcard_listener", "exposure", "medium",
            "Unexpected service listening on wildcard address",
            unexpected,
            "Confirm the listener is intentional or add the port to SIFI_EXPECTED_LISTENERS / --expected-listeners.",
            "manual",
        ));
    }

    let (firewall, fw_evidence) = firewall_posture();
    if firewall == "inactive" {
        let mut ev = fw_evidence;
        ev.push("no active ufw/nftables/iptables/pf/firewalld rules detected".to_string());
        findings.push(finding(
            "firewall_inactive", "firewall", "high",
            "No active host firewall detected",
            ev,
            "Enable ufw/nftables/iptables/pf with a default-deny inbound policy.",
            "manual",
        ));
    } else if firewall == "active" {
        findings.push(finding(
            "firewall_active", "firewall", "info",
            "Host firewall is active",
            fw_evidence,
            "Review firewall rules periodically.",
            "manual",
        ));
    }

    let ssh = ssh_config_values();
    if ssh.get("permitrootlogin").map(|v| v.eq_ignore_ascii_case("yes")).unwrap_or(false) {
        findings.push(finding(
            "ssh_root_login", "auth", "high",
            "SSH PermitRootLogin is enabled",
            vec!["/etc/ssh/sshd_config: PermitRootLogin yes".to_string()],
            "Set PermitRootLogin no and use an unprivileged account with sudo.",
            "manual",
        ));
    }
    if ssh.get("passwordauthentication").map(|v| v.eq_ignore_ascii_case("yes")).unwrap_or(false) {
        findings.push(finding(
            "ssh_password_auth", "auth", "medium",
            "SSH password authentication is enabled",
            vec!["/etc/ssh/sshd_config: PasswordAuthentication yes".to_string()],
            "Disable password authentication and enforce SSH keys or SSO.",
            "manual",
        ));
    }
    let failures = auth_failure_count();
    if failures >= 10 {
        findings.push(finding(
            "auth_failure_spike", "auth", "medium",
            "Authentication failure spike in recent logs",
            vec![format!("{failures} failed auth events in last 200 log lines")],
            "Review auth logs for brute-force activity and restrict inbound SSH.",
            "manual",
        ));
    }

    let suid = suid_sgid_anomalies();
    if !suid.is_empty() {
        findings.push(finding(
            "suid_sgid_anomaly", "privilege", "high",
            "Unexpected SUID/SGID binaries found",
            suid,
            "Verify each binary against the distro package database and remove unnecessary setuid bits.",
            "manual",
        ));
    }
    let writable = world_writable_paths();
    if !writable.is_empty() {
        findings.push(finding(
            "world_writable_config", "privilege", "high",
            "World-writable sensitive config/unit path",
            writable,
            "Remove world-write bits (chmod o-w) and restrict ownership to root:root or root:sifi-agent.",
            "manual",
        ));
    }

    if let Some(expected) = &cfg.expected_os_id {
        if !os.id.eq_ignore_ascii_case(expected) {
            findings.push(finding(
                "os_baseline_drift", "drift", "medium",
                "OS distribution differs from configured baseline",
                vec![format!("expected={expected}, observed={}", os.id)],
                "Investigate host replacement or update SIFI_EXPECTED_OS_ID.",
                "manual",
            ));
        }
    }
    if let Some(expected) = &cfg.expected_os_version {
        if !os.version_id.eq_ignore_ascii_case(expected) {
            findings.push(finding(
                "os_version_drift", "drift", "medium",
                "OS version differs from configured baseline",
                vec![format!("expected={expected}, observed={}", os.version_id)],
                "Review distro upgrade status or update SIFI_EXPECTED_OS_VERSION.",
                "manual",
            ));
        }
    }
    if let Some(prefix) = &cfg.expected_kernel_prefix {
        if !os.kernel.starts_with(prefix) {
            findings.push(finding(
                "kernel_baseline_drift", "drift", "medium",
                "Kernel differs from configured baseline",
                vec![format!("expected_prefix={prefix}, observed={}", os.kernel)],
                "Review kernel/package updates or update SIFI_EXPECTED_KERNEL_PREFIX.",
                "manual",
            ));
        }
    }
    if EOL_KERNEL_PREFIXES.iter().any(|p| os.kernel.starts_with(p)) {
        findings.push(finding(
            "kernel_eol_indicator", "drift", "low",
            "Kernel version matches a known legacy/EOL line",
            vec![format!("kernel={}", os.kernel)],
            "Check vendor security advisories and plan a kernel/distro upgrade.",
            "manual",
        ));
    }
    if let Ok(meta) = fs::metadata(&docker.socket_path) {
        let mode = meta.permissions().mode();
        if mode & 0o006 == 0o006 {
            findings.push(finding(
                "docker_socket_world_accessible", "exposure", "high",
                "Docker socket is world-readable/writable",
                vec![format!("{} (mode {:o})", docker.socket_path, mode & 0o777)],
                "Restrict socket permissions to root:docker (0660) or avoid exposing the daemon socket.",
                "manual",
            ));
        }
    }

    let versions = package_versions(pkg_manager);
    if versions.is_empty() {
        findings.push(finding(
            "package_inventory_unavailable", "drift", "info",
            "Package version inventory unavailable",
            vec![],
            "Ensure the distro package query tool is available for vulnerability/drift checks.",
            "manual",
        ));
    } else {
        findings.extend(known_vulnerable_indicators(&versions));
    }

    let self_healing = evaluate_self_healing(cfg, systemd, &mut findings);
    findings.sort_by_key(|f| severity_rank(&f.severity));
    findings.truncate(MAX_SECURITY_FINDINGS);
    let posture = if findings.iter().any(|f| f.severity == "critical") {
        "critical"
    } else if findings.iter().any(|f| f.severity == "high") {
        "high"
    } else if findings.iter().any(|f| f.severity == "medium") {
        "warning"
    } else if findings.iter().any(|f| f.severity == "low") {
        "notice"
    } else {
        "ok"
    };

    SecurityAudit {
        schema_version: 1,
        posture: posture.to_string(),
        listeners: listeners
            .iter()
            .take(50)
            .map(|(a, p)| redact_evidence(&format!("{a}:{p} ({})", port_name(*p))))
            .collect(),
        firewall,
        package_versions: bound_evidence(versions),
        findings,
        self_healing,
    }
}

fn evaluate_self_healing(
    cfg: &SecurityConfig,
    systemd: &SystemdProbe,
    findings: &mut [SecurityFinding],
) -> SelfHealingStatus {
    let has_breach = findings.iter().any(|f| matches!(f.severity.as_str(), "high" | "critical"));
    let allowlist: Vec<String> = cfg.self_heal_allowlist.iter().cloned().collect();
    let mut actions = Vec::new();
    let mode = if has_breach && cfg.breach_gate == "quarantine_on_high" {
        "quarantine"
    } else if cfg.self_heal_enabled {
        "bounded_auto_heal"
    } else {
        "observe_only"
    };

    if has_breach && cfg.breach_gate == "quarantine_on_high" {
        actions.push("quarantine: high/critical findings present; autonomous restarts suppressed".to_string());
        for f in findings.iter_mut() {
            f.remediation_status = if matches!(f.severity.as_str(), "high" | "critical") {
                "quarantined"
            } else {
                "escalated"
            }.to_string();
        }
    } else if cfg.self_heal_enabled && mode == "bounded_auto_heal" {
        let now = now_unix();
        let mut guard = LAST_HEAL.lock().unwrap_or_else(|e| e.into_inner());
        let state = guard.get_or_insert_with(HashMap::new);
        for unit in &systemd.failed_units {
            if !cfg.self_heal_allowlist.contains(unit) { continue; }
            let key = format!("{}:{unit}", host_uid());
            let last = state.get(&key).copied().unwrap_or(0);
            if now.saturating_sub(last) < cfg.self_heal_cooldown_seconds {
                actions.push(format!("cooldown_active:{unit}"));
                continue;
            }
            let ok = Command::new("systemctl")
                .args(["--quiet", "restart", unit])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            state.insert(key, now);
            actions.push(if ok { format!("auto_restarted:{unit}") } else { format!("restart_failed:{unit}") });
            for f in findings.iter_mut() {
                if f.category == "service_drift" && f.evidence.iter().any(|e| e.contains(unit)) {
                    f.remediation_status = if ok { "auto_remediated" } else { "escalated" }.to_string();
                }
            }
        }
        if actions.is_empty() {
            actions.push("none".to_string());
        }
    } else {
        actions.push("observe_only: set SIFI_SELF_HEAL_ENABLED=true with an explicit unit allowlist to enable bounded restarts".to_string());
    }

    SelfHealingStatus {
        enabled: cfg.self_heal_enabled && !has_breach,
        mode: mode.to_string(),
        allowlist,
        cooldown_seconds: cfg.self_heal_cooldown_seconds,
        breach_gate: cfg.breach_gate.clone(),
        actions: actions.into_iter().take(10).map(|s| redact_evidence(&s)).collect(),
    }
}

fn collect_probe(extra_allowlist: &[String], cli_listeners: &[String]) -> ProbeReport {
    let (os, os_name, os_version) = os_probe();
    let systemd = systemd_probe(&parse_allowlist(extra_allowlist));
    let docker = docker_probe();
    let pkg_manager = detect_pkg_manager();
    let security = collect_security_audit(&security_config(cli_listeners), &os, &systemd, &docker, &pkg_manager);
    ProbeReport {
        schema_version: 3,
        collected_at_unix: now_unix(),
        host_uid: host_uid(),
        hostname: gethostname::gethostname().to_string_lossy().to_string(),
        os_name,
        os_version,
        agent_version: AGENT_VERSION.to_string(),
        os,
        init: detect_init(),
        pkg_manager,
        identity: IdentityProbe {
            uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() },
            euid: unsafe { libc::geteuid() },
            egid: unsafe { libc::getegid() },
            username: username(),
            groups: groups(),
        },
        systemd,
        docker,
        capabilities: capability_probe(),
        security,
    }
}

fn chown_root_group(path: &Path, group: &str) {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let grp = std::ffi::CString::new(group).unwrap_or_default();
    let cpath = match std::ffi::CString::new(path.to_string_lossy().as_bytes()) {
        Ok(c) => c,
        Err(_) => return,
    };
    unsafe {
        let g = libc::getgrnam(grp.as_ptr());
        if !g.is_null() {
            libc::chown(cpath.as_ptr(), 0, (*g).gr_gid);
        }
    }
}

fn atomic_write(path: &Path, body: &[u8], mode: u32, group: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o750)).ok();
        chown_root_group(parent, group);
    }
    let tmp = path.with_file_name(format!(
        ".{}.{}.tmp",
        path.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id()
    ));
    let result = (|| -> Result<(), String> {
        let mut f = File::create(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
        f.write_all(body).map_err(|e| format!("write {}: {e}", tmp.display()))?;
        f.sync_all().map_err(|e| format!("sync {}: {e}", tmp.display()))?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))
            .map_err(|e| format!("chmod {}: {e}", tmp.display()))?;
        chown_root_group(&tmp, group);
        fs::rename(&tmp, path).map_err(|e| format!("rename -> {}: {e}", path.display()))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn write_probe_atomic(path: &Path, probe: &ProbeReport, pretty: bool) -> Result<(), String> {
    let body = if pretty {
        serde_json::to_vec_pretty(probe)
    } else {
        serde_json::to_vec(probe)
    }
    .map_err(|e| e.to_string())?;
    atomic_write(path, &body, 0o640, "sifi-agent")
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn unquote_env(value: &str) -> String {
    let v = value.trim();
    if v.len() >= 2 && v.starts_with('\'') && v.ends_with('\'') {
        v[1..v.len() - 1].replace("'\\''", "'")
    } else if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        v[1..v.len() - 1].replace("\\\"", "\"").replace("\\\\", "\\")
    } else {
        v.to_string()
    }
}

fn parse_env_file(path: &Path) -> Result<Lease, String> {
    let data = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut map: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for line in data.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.trim().to_string(), unquote_env(v));
        }
    }
    Ok(Lease {
        api_url: map.get("SIFI_AGENT_API_URL").cloned().unwrap_or_default(),
        tenant_id: map.get("SIFI_AGENT_TENANT_ID").cloned().unwrap_or_default(),
        host_id: map.get("SIFI_AGENT_HOST_ID").cloned().unwrap_or_default(),
        host_uid: map.get("SIFI_AGENT_HOST_UID").cloned().unwrap_or_default(),
        host_secret: map.get("SIFI_AGENT_HOST_SECRET").cloned().unwrap_or_default(),
        probe_path: map
            .get("SIFI_AGENT_PROBE_PATH")
            .cloned()
            .unwrap_or_else(default_probe_path),
        enrollment_key_id: map.get("SIFI_ENROLLMENT_KEY_ID").cloned().filter(|v| !v.is_empty()),
        revoked_reason: map.get("SIFI_AGENT_REVOKED_REASON").cloned().filter(|v| !v.is_empty()),
    })
}

fn write_lease_env(path: &Path, lease: &Lease) -> Result<(), String> {
    let mut body = format!(
        "# Managed by sifi-agent; do not edit manually.\n\
         SIFI_AGENT_API_URL={}\n\
         SIFI_AGENT_TENANT_ID={}\n\
         SIFI_AGENT_HOST_ID={}\n\
         SIFI_AGENT_HOST_UID={}\n\
         SIFI_AGENT_HOST_SECRET={}\n\
         SIFI_AGENT_PROBE_PATH={}\n",
        shell_quote(&lease.api_url),
        shell_quote(&lease.tenant_id),
        shell_quote(&lease.host_id),
        shell_quote(&lease.host_uid),
        shell_quote(&lease.host_secret),
        shell_quote(&lease.probe_path),
    );
    if let Some(key_id) = &lease.enrollment_key_id {
        body.push_str(&format!("SIFI_ENROLLMENT_KEY_ID={}\n", shell_quote(key_id)));
    }
    if let Some(reason) = &lease.revoked_reason {
        body.push_str(&format!("SIFI_AGENT_REVOKED_REASON={}\n", shell_quote(reason)));
    }
    atomic_write(path, body.as_bytes(), 0o600, "root")
}

fn load_lease(env_path: &Path) -> Result<Lease, String> {
    if env_path.exists() {
        let lease = parse_env_file(env_path)?;
        if validate_lease(&lease).is_ok() {
            return Ok(lease);
        }
    }
    let legacy = Path::new(DEFAULT_CREDENTIALS);
    if legacy.exists() {
        let data = fs::read_to_string(legacy).map_err(|e| format!("read {}: {e}", legacy.display()))?;
        if let Ok(c) = serde_json::from_str::<LegacyCredentials>(&data) {
            let lease = Lease {
                api_url: c.api_url,
                tenant_id: c.tenant_id,
                host_id: c.host_id,
                host_uid: c.host_uid,
                host_secret: c.host_secret,
                probe_path: default_probe_path(),
                enrollment_key_id: None,
                revoked_reason: None,
            };
            if validate_lease(&lease).is_ok() {
                return Ok(lease);
            }
        }
    }
    Err("Not enrolled. Run: sudo sifi-agent enroll --server <NODE_BFF_ORIGIN> --token <ENROLLMENT_TOKEN>".to_string())
}

fn validate_lease(lease: &Lease) -> Result<(), String> {
    if lease.api_url.trim().is_empty() {
        return Err("missing api_url".to_string());
    }
    if lease.tenant_id.trim().is_empty() {
        return Err("missing tenant_id".to_string());
    }
    if lease.host_id.trim().is_empty() {
        return Err("missing host_id".to_string());
    }
    if lease.host_uid.trim().is_empty() {
        return Err("missing host_uid".to_string());
    }
    if lease.host_secret.trim().is_empty() {
        return Err("missing host_secret".to_string());
    }
    Ok(())
}

fn is_valid_token_format(token: &str) -> bool {
    if let Some(rest) = token.strip_prefix("sifi_tok_") {
        return rest.len() == 43 && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    }
    if let Some(rest) = token.strip_prefix("sifi_enroll_") {
        return rest.len() == 32 && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    }
    false
}

const DEFAULT_SERVER_URL: &str = "https://sifi-system.onrender.com";

fn env_enroll_token() -> Option<String> {
    std::env::var("SIFI_ENROLL_TOKEN")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| {
            std::env::var("SIFI_ENROLLMENT_TOKEN")
                .ok()
                .filter(|v| !v.trim().is_empty())
        })
}

fn resolve_token_arg(arg: Option<String>, env_token: Option<String>, interactive: bool) -> Result<String, String> {
    let v = if let Some(t) = arg {
        t.trim().to_string()
    } else if let Some(t) = env_token {
        t.trim().to_string()
    } else if interactive {
        rpassword::prompt_password("Enrollment token: ")
            .map_err(|e| format!("could not read token: {e}"))?
            .trim()
            .to_string()
    } else {
        return Err("invalid token (pass --token or set SIFI_ENROLL_TOKEN)".to_string());
    };
    if v.is_empty() || !is_valid_token_format(&v) {
        return Err("invalid token".to_string());
    }
    Ok(v)
}

fn read_token(arg: Option<String>) -> Result<String, String> {
    let interactive = std::env::var("DEBIAN_FRONTEND").as_deref() != Ok("noninteractive") && atty_stdin();
    resolve_token_arg(arg, env_enroll_token(), interactive)
}

fn atty_stdin() -> bool {
    unsafe { libc::isatty(libc::STDIN_FILENO) == 1 }
}

fn normalize_server(server: Option<String>) -> Result<String, String> {
    let raw = server
        .or_else(|| std::env::var("SIFI_SERVER_URL").ok())
        .unwrap_or_else(|| DEFAULT_SERVER_URL.to_string());
    let mut api = raw.trim().trim_end_matches('/').to_string();
    if api.is_empty() {
        return Err("Server URL is required (Node BFF origin).".to_string());
    }
    if !api.starts_with("https://") && !api.starts_with("http://") {
        return Err("Server URL must start with https:// or http://".to_string());
    }
    if let Some(stripped) = api.strip_suffix("/api") {
        api = stripped.to_string();
    }
    eprintln!("note: --server must be the Sifi Node BFF API origin or a reverse proxy forwarding /api");
    let _ = std::env::var("SIFI_ALLOW_STATIC_ORIGIN");
    Ok(api)
}

fn post_json_raw(url: &str, body: &Value, bearer: Option<&str>) -> Result<(u16, String), String> {
    let client = reqwest::blocking::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(10))
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .map_err(|e| format!("network error: {e}"))?;
    let mut req = client.post(url).json(body);
    if let Some(token) = bearer {
        req = req.bearer_auth(token);
    }
    let resp = req.send().map_err(|e| {
        if e.is_timeout() {
            "network error: request timed out".to_string()
        } else if e.is_connect() {
            "network error: could not connect to server".to_string()
        } else {
            format!("network error: {e}")
        }
    })?;
    let status = resp.status().as_u16();
    let text = resp.text().unwrap_or_default();
    Ok((status, text))
}

fn post_json<T: for<'de> Deserialize<'de>>(url: &str, body: &Value, bearer: Option<&str>) -> Result<T, String> {
    let (status, text) = post_json_raw(url, body, bearer)?;
    if !(200..300).contains(&status) {
        if let Ok(err) = serde_json::from_str::<ApiErrorResponse>(&text) {
            let code = err.error.unwrap_or_else(|| "request_failed".to_string());
            let msg = err.message.unwrap_or_else(|| "Request failed.".to_string());
            return Err(format!("[{code}]: {msg}"));
        }
        return Err(format!("[http_{}]: Request failed. Please try again.", status));
    }
    serde_json::from_str(&text).map_err(|_| "invalid server response".to_string())
}

fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Probe { pretty, write, expected_listeners } => cmd_probe(pretty, write.as_deref(), &expected_listeners),
        Commands::Enroll {
            server,
            token,
            env_out,
            credentials_out,
            probe_out,
            allowlist,
            no_heartbeat,
            expected_listeners,
        } => cmd_enroll(
            &cli.env_file,
            server,
            token,
            env_out.as_deref().or(credentials_out.as_deref()),
            probe_out.as_deref(),
            &allowlist,
            no_heartbeat,
            &expected_listeners,
        ),
        Commands::Status => cmd_status(&cli.env_file),
        Commands::Run {
            heartbeat_seconds,
            once,
        } => cmd_run(&cli.env_file, heartbeat_seconds, once),
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn cmd_probe(pretty: bool, write: Option<&Path>, expected_listeners: &[String]) -> Result<(), String> {
    let probe = collect_probe(&[], expected_listeners);
    let out = if pretty {
        serde_json::to_string_pretty(&probe)
    } else {
        serde_json::to_string(&probe)
    }
    .map_err(|e| e.to_string())?;
    println!("{out}");
    if let Some(path) = write {
        write_probe_atomic(path, &probe, pretty)?;
    }
    Ok(())
}

fn cmd_enroll(
    default_env: &Path,
    server: Option<String>,
    token_arg: Option<String>,
    env_out: Option<&Path>,
    probe_out: Option<&Path>,
    allowlist: &[String],
    no_heartbeat: bool,
    expected_listeners: &[String],
) -> Result<(), String> {
    let token = read_token(token_arg)?;
    let api = normalize_server(server)?;
    let probe = collect_probe(allowlist, expected_listeners);
    let probe_path = probe_out.unwrap_or(Path::new(DEFAULT_PROBE_PATH));
    if let Err(e) = write_probe_atomic(probe_path, &probe, true) {
        eprintln!("warning: could not write probe.json: {e}");
    }
    let url = format!("{api}/api/agent/enroll");
    let body = serde_json::json!({
        "enrollment_token": token,
        "host_uid": probe.host_uid,
        "hostname": probe.hostname,
        "os_name": probe.os.name,
        "os_version": probe.os.version_id,
        "agent_version": probe.agent_version,
        "probe_json": probe,
    });
    let (status, text) = post_json_raw(&url, &body, None)?;
    if status == 401 || status == 403 {
        return Err("invalid token".to_string());
    }
    if !(200..300).contains(&status) {
        return Err(format!("[http_{}]: Enrollment failed. Please try again.", status));
    }
    let resp: EnrollResponse = serde_json::from_str(&text).map_err(|_| "invalid token".to_string())?;
    if resp.ok != Some(true) {
        return Err("invalid token".to_string());
    }
    let lease = Lease {
        api_url: api,
        tenant_id: resp.tenant_id.ok_or("invalid token")?,
        host_id: resp.host_id.ok_or("invalid token")?,
        host_uid: resp.host_uid.ok_or("invalid token")?,
        host_secret: resp.host_secret.ok_or("invalid token")?,
        probe_path: probe_path.to_string_lossy().to_string(),
        enrollment_key_id: resp.enrollment_key_id,
        revoked_reason: None,
    };
    validate_lease(&lease).map_err(|_| "invalid token".to_string())?;
    let dest = env_out.unwrap_or(default_env);
    write_lease_env(dest, &lease)?;
    if !no_heartbeat {
        let hb = serde_json::json!({
            "agent_version": lease_host_version(&probe),
            "hostname": probe.hostname,
        });
        let _: Value = post_json(&format!("{}/api/agent/heartbeat", lease.api_url), &hb, Some(&lease.host_secret))?;
    }
    restart_agent_service()?;
    println!(
        "{}",
        serde_json::json!({
            "ok": true,
            "credential_path": dest.display().to_string(),
            "probe_path": probe_path.display().to_string(),
            "host_id": lease.host_id,
            "tenant_id": lease.tenant_id,
            "enrollment_key_id": lease.enrollment_key_id,
        })
    );
    Ok(())
}

fn lease_host_version(probe: &ProbeReport) -> String {
    probe.agent_version.clone()
}

fn restart_agent_service() -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0 {
        return Ok(());
    }
    match Command::new("systemctl").args(["restart", "sifi.service"]).output() {
        Ok(out) if out.status.success() => Ok(()),
        Ok(out) => Err(format!(
            "could not start sifi.service: {}",
            redact_evidence(&String::from_utf8_lossy(&out.stderr))
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            eprintln!("note: systemctl not found; sifi.service was not restarted");
            Ok(())
        }
        Err(e) => Err(format!("could not start sifi.service: {e}")),
    }
}

fn cmd_status(env_path: &Path) -> Result<(), String> {
    let lease = match load_lease(env_path) {
        Ok(l) => l,
        Err(_) => {
            println!("Not enrolled. Run: sudo sifi-agent enroll --server <NODE_BFF_ORIGIN> --token <ENROLLMENT_TOKEN>");
            return Ok(());
        }
    };
    println!(
        "{}",
        serde_json::json!({
            "ok": true,
            "credential_path": env_path.display().to_string(),
            "api_url": lease.api_url,
            "tenant_id": lease.tenant_id,
            "host_id": lease.host_id,
            "host_uid": lease.host_uid,
            "host_secret_present": !lease.host_secret.is_empty(),
            "probe_path": lease.probe_path,
            "enrollment_key_id": lease.enrollment_key_id,
            "revoked_reason": lease.revoked_reason,
        })
    );
    Ok(())
}

fn probe_digest(probe: &ProbeReport) -> String {
    let mut v = serde_json::to_value(probe).unwrap_or(Value::Null);
    if let Some(obj) = v.as_object_mut() {
        obj.remove("collected_at_unix");
    }
    serde_json::to_string(&v).unwrap_or_default()
}

fn lease_rejection_reason(resp: reqwest::blocking::Response) -> Option<String> {
    let body = resp.text().ok()?;
    let value: Value = serde_json::from_str(&body).ok()?;
    value.get("reason").and_then(|v| v.as_str()).map(str::to_string)
}

fn mark_lease_revoked(env_path: &Path, lease: &Lease, reason: &str) {
    let mut revoked = lease.clone();
    revoked.revoked_reason = Some(reason.to_string());
    let _ = write_lease_env(env_path, &revoked);
}

fn cmd_run(env_path: &Path, heartbeat_seconds: u64, once: bool) -> Result<(), String> {
    let lease = load_lease(env_path)?;
    let client = reqwest::blocking::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(10))
        .timeout(std::time::Duration::from_secs(20))
        .build()
        .map_err(|e| format!("network error: {e}"))?;
    let base = lease.api_url.trim_end_matches('/');
    let hb_url = format!("{base}/api/agent/heartbeat");
    let probe_url = format!("{base}/api/agent/probe");
    let probe_path = Path::new(&lease.probe_path);
    let mut last_digest = String::new();
    loop {
        let probe = collect_probe(&[], &[]);
        if let Err(e) = write_probe_atomic(probe_path, &probe, true) {
            eprintln!("warning: could not write probe.json: {e}");
        }
        let digest = probe_digest(&probe);
        if digest != last_digest {
            let probe_body = serde_json::json!({
                "agent_version": probe.agent_version,
                "hostname": probe.hostname,
                "os_name": probe.os.name,
                "os_version": probe.os.version_id,
                "probe_json": probe,
            });
            let resp = client
                .post(&probe_url)
                .bearer_auth(&lease.host_secret)
                .json(&probe_body)
                .send()
                .map_err(|e| if e.is_timeout() { "network error: request timed out".to_string() } else if e.is_connect() { "network error: could not connect to server".to_string() } else { format!("network error: {e}") })?;
            if !resp.status().is_success() {
                if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
                    let reason = lease_rejection_reason(resp).unwrap_or_else(|| "host_revoked".to_string());
                    mark_lease_revoked(env_path, &lease, &reason);
                    return Err(format!("[{reason}]: Host lease terminated; re-enroll with a new active enrollment key."));
                }
                return Err(format!("[http_{}]: Probe sync failed.", resp.status().as_u16()));
            }
            last_digest = digest;
        }
        let hb_body = serde_json::json!({
            "agent_version": probe.agent_version,
            "hostname": probe.hostname,
        });
        let resp = client
            .post(&hb_url)
            .bearer_auth(&lease.host_secret)
            .json(&hb_body)
            .send()
            .map_err(|e| if e.is_timeout() { "network error: request timed out".to_string() } else if e.is_connect() { "network error: could not connect to server".to_string() } else { format!("network error: {e}") })?;
        if !resp.status().is_success() {
            if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
                let reason = lease_rejection_reason(resp).unwrap_or_else(|| "host_revoked".to_string());
                mark_lease_revoked(env_path, &lease, &reason);
                return Err(format!("[{reason}]: Host lease terminated; re-enroll with a new active enrollment key."));
            }
            return Err(format!("[http_{}]: Heartbeat failed.", resp.status().as_u16()));
        }
        println!(
            "{}",
            serde_json::json!({"ok": true, "heartbeat": "sent", "probe_synced": true, "host_id": lease.host_id, "ts": now_unix()})
        );
        if once {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(heartbeat_seconds.max(10)));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sifi_agent_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn atomic_probe_write_replaces_file_without_temps() {
        let dir = temp_dir("probe");
        let path = dir.join("nested").join("probe.json");
        let mut probe = collect_probe(&[], &[]);
        write_probe_atomic(&path, &probe, true).unwrap();
        let first = fs::read_to_string(&path).unwrap();
        assert!(first.contains("\"os\""));
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o640);
        probe.collected_at_unix = now_unix() + 10;
        write_probe_atomic(&path, &probe, false).unwrap();
        let second = fs::read_to_string(&path).unwrap();
        assert_ne!(first, second);
        let leftovers: Vec<_> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lease_env_roundtrip_and_permissions() {
        let dir = temp_dir("lease");
        let path = dir.join("agent.env");
        let lease = Lease {
            api_url: "https://sifi-system.onrender.com".to_string(),
            tenant_id: "2260b103-384b-490e-8fec-75a50f797fdd".to_string(),
            host_id: "11111111-1111-4111-8111-111111111111".to_string(),
            host_uid: "machine-id".to_string(),
            host_secret: "sifi_host_abc'def".to_string(),
            probe_path: DEFAULT_PROBE_PATH.to_string(),
            enrollment_key_id: Some("22222222-2222-4222-8222-222222222222".to_string()),
            revoked_reason: None,
        };
        write_lease_env(&path, &lease).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let loaded = parse_env_file(&path).unwrap();
        assert_eq!(loaded.host_secret, lease.host_secret);
        assert_eq!(loaded.api_url, lease.api_url);
        assert_eq!(loaded.probe_path, DEFAULT_PROBE_PATH);
        assert_eq!(loaded.enrollment_key_id, lease.enrollment_key_id);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn probe_schema_contains_required_host_fields() {
        let probe = collect_probe(&["nginx.service,custom.service".to_string()], &[]);
        let v = serde_json::to_value(&probe).unwrap();
        assert!(!v["os"]["id"].as_str().unwrap_or_default().is_empty());
        assert!(v["os"]["id_like"].is_string());
        assert!(v["os"]["version_id"].is_string());
        assert!(v["os"]["arch"].is_string());
        assert!(v["os"]["kernel"].is_string());
        assert!(v["init"].is_string());
        assert!(v["pkg_manager"].is_string());
        assert_eq!(v["docker"]["socket_present"], Path::new("/var/run/docker.sock").exists());
        assert!(v["systemd"]["allowlisted_units"].as_array().unwrap().len() >= DEFAULT_UNIT_ALLOWLIST.len());
        assert!(v["capabilities"]["can_read"].is_array());
        assert!(v["security"]["findings"].is_array());
        assert!(v["security"]["self_healing"]["mode"].is_string());
        assert!(v["security"]["listeners"].is_array());
    }

    #[test]
    fn security_audit_redacts_secrets_and_bounds_output() {
        assert_eq!(redact_evidence("Authorization: Bearer abc"), "<redacted>");
        assert_eq!(redact_evidence("token=sifi_tok_123456"), "<redacted>");
        let raw = format!("sifi_tok_{}", "a".repeat(50));
        assert_eq!(redact_evidence(&raw), "<redacted>");
        let ev = bound_evidence((0..50).map(|i| format!("event {i}")).collect());
        assert!(ev.len() <= MAX_EVIDENCE_ITEMS);
    }

    #[test]
    fn security_audit_self_healing_defaults_to_observe_only() {
        let report = collect_probe(&[], &[]);
        assert_eq!(report.security.self_healing.enabled, false);
        assert!(matches!(report.security.self_healing.mode.as_str(), "quarantine" | "observe_only"));
        assert!(report.security.findings.len() <= MAX_SECURITY_FINDINGS);
    }

    #[test]
    fn security_audit_flags_known_vulnerable_package_indicators() {
        let versions = vec![
            "openssl=1.1.1f-1ubuntu2".to_string(),
            "openssh-server=7.9p1-10".to_string(),
            "sudo=1.8.31p1".to_string(),
        ];
        let findings = known_vulnerable_indicators(&versions);
        let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
        assert!(ids.contains(&"legacy_openssl_indicator"));
        assert!(ids.contains(&"legacy_openssh_indicator"));
        assert!(ids.contains(&"legacy_sudo_indicator"));
        assert!(findings.iter().all(|f| f.remediation_status == "manual"));
        assert!(known_vulnerable_indicators(&["openssl=3.0.13".to_string()]).is_empty());
    }

    #[test]
    fn token_format_validation() {
        let raw = format!("sifi_tok_{}", "a".repeat(43));
        assert!(is_valid_token_format(&raw));
        assert!(is_valid_token_format(&format!("sifi_enroll_{}", "b".repeat(32))));
        assert!(!is_valid_token_format("sifi_tok_short"));
        assert!(!is_valid_token_format("not_a_token"));
    }

    #[test]
    fn server_normalization_strips_api_suffix() {
        assert_eq!(normalize_server(Some("https://sifi-system.onrender.com/api/".to_string())).unwrap(), "https://sifi-system.onrender.com");
        assert!(normalize_server(Some("ftp://bad".to_string())).is_err());
    }

    #[test]
    fn server_defaults_to_public_bff_origin() {
        assert_eq!(normalize_server(None).unwrap(), DEFAULT_SERVER_URL);
    }

    #[test]
    fn token_resolution_requires_noninteractive_token() {
        let valid = format!("sifi_tok_{}", "a".repeat(43));
        assert_eq!(resolve_token_arg(Some(valid.clone()), Some("ignored".to_string()), false).unwrap(), valid);
        assert_eq!(resolve_token_arg(None, Some(valid.clone()), false).unwrap(), valid);
        assert_eq!(resolve_token_arg(None, Some(valid.clone()), true).unwrap(), valid);
        assert_eq!(resolve_token_arg(None, None, false).unwrap_err(), "invalid token (pass --token or set SIFI_ENROLL_TOKEN)");
        assert!(resolve_token_arg(None, None, true).is_err());
    }
}
