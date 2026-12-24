use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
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

#[derive(Parser, Debug)]
#[command(name = "sifi-aws-agent", bin_name = "sifi-aws-agent", version, about = "Sifi host agent")]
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
    },
    /// Enroll this host with a tenant enrollment token
    Enroll {
        /// Base URL of the Sifi Node BFF ingress/API origin
        #[arg(long = "server", alias = "api-url")]
        server: Option<String>,
        /// Enrollment token (or SIFI_ENROLLMENT_TOKEN env; hidden prompt/stdin otherwise)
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

#[derive(Debug, Deserialize)]
struct EnrollResponse {
    ok: Option<bool>,
    tenant_id: Option<String>,
    host_id: Option<String>,
    host_uid: Option<String>,
    host_secret: Option<String>,
    error: Option<String>,
    message: Option<String>,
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

fn collect_probe(extra_allowlist: &[String]) -> ProbeReport {
    let (os, os_name, os_version) = os_probe();
    ProbeReport {
        schema_version: 2,
        collected_at_unix: now_unix(),
        host_uid: host_uid(),
        hostname: gethostname::gethostname().to_string_lossy().to_string(),
        os_name,
        os_version,
        agent_version: AGENT_VERSION.to_string(),
        os,
        init: detect_init(),
        pkg_manager: detect_pkg_manager(),
        identity: IdentityProbe {
            uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() },
            euid: unsafe { libc::geteuid() },
            egid: unsafe { libc::getegid() },
            username: username(),
            groups: groups(),
        },
        systemd: systemd_probe(&parse_allowlist(extra_allowlist)),
        docker: docker_probe(),
        capabilities: capability_probe(),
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
    })
}

fn write_lease_env(path: &Path, lease: &Lease) -> Result<(), String> {
    let body = format!(
        "# Managed by sifi-aws-agent; do not edit manually.\n\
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
    atomic_write(path, body.as_bytes(), 0o640, "sifi-agent")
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
            };
            if validate_lease(&lease).is_ok() {
                return Ok(lease);
            }
        }
    }
    Err("Not enrolled. Run: sudo sifi-aws-agent enroll --server <NODE_BFF_ORIGIN> --token <ENROLLMENT_TOKEN>".to_string())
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

fn read_token(arg: Option<String>) -> Result<String, String> {
    let raw = if let Some(t) = arg {
        t
    } else if let Ok(t) = std::env::var("SIFI_ENROLLMENT_TOKEN") {
        t
    } else if std::env::var("DEBIAN_FRONTEND").as_deref() == Ok("noninteractive") {
        return Err("Auth token is required (set SIFI_ENROLLMENT_TOKEN or pass --token).".to_string());
    } else if atty_stdin() {
        rpassword::prompt_password("Enrollment token: ").map_err(|e| format!("could not read token: {e}"))?
    } else {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf).map_err(|e| format!("could not read token: {e}"))?;
        buf
    };
    let v = raw.trim().to_string();
    if v.is_empty() {
        return Err("Auth token is required.".to_string());
    }
    if !is_valid_token_format(&v) {
        return Err("Auth token is invalid or revoked.".to_string());
    }
    Ok(v)
}

fn atty_stdin() -> bool {
    unsafe { libc::isatty(libc::STDIN_FILENO) == 1 }
}

fn normalize_server(server: Option<String>) -> Result<String, String> {
    let raw = server
        .or_else(|| std::env::var("SIFI_SERVER_URL").ok())
        .unwrap_or_default();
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
    if api.contains("netlify.app") && std::env::var("SIFI_ALLOW_STATIC_ORIGIN").as_deref() != Ok("true") {
        eprintln!("warning: --server should point to the Node BFF API origin, not the static Netlify origin unless proxied");
    }
    Ok(api)
}

fn post_json<T: for<'de> Deserialize<'de>>(url: &str, body: &Value, bearer: Option<&str>) -> Result<T, String> {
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
    let status = resp.status();
    let text = resp.text().unwrap_or_default();
    if !status.is_success() {
        if let Ok(err) = serde_json::from_str::<ApiErrorResponse>(&text) {
            let code = err.error.unwrap_or_else(|| "request_failed".to_string());
            let msg = err.message.unwrap_or_else(|| "Request failed.".to_string());
            return Err(format!("[{code}]: {msg}"));
        }
        return Err(format!("[http_{}]: Request failed. Please try again.", status.as_u16()));
    }
    serde_json::from_str(&text).map_err(|_| "invalid server response".to_string())
}

fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Probe { pretty, write } => cmd_probe(pretty, write.as_deref()),
        Commands::Enroll {
            server,
            token,
            env_out,
            credentials_out,
            probe_out,
            allowlist,
            no_heartbeat,
        } => cmd_enroll(
            &cli.env_file,
            server,
            token,
            env_out.as_deref().or(credentials_out.as_deref()),
            probe_out.as_deref(),
            &allowlist,
            no_heartbeat,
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

fn cmd_probe(pretty: bool, write: Option<&Path>) -> Result<(), String> {
    let probe = collect_probe(&[]);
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
) -> Result<(), String> {
    let token = read_token(token_arg)?;
    let api = normalize_server(server)?;
    let probe = collect_probe(allowlist);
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
    let resp: EnrollResponse = post_json(&url, &body, None)?;
    if resp.ok != Some(true) {
        let code = resp.error.unwrap_or_else(|| "enrollment_failed".to_string());
        let msg = resp.message.unwrap_or_else(|| "Enrollment failed.".to_string());
        return Err(format!("[{code}]: {msg}"));
    }
    let lease = Lease {
        api_url: api,
        tenant_id: resp.tenant_id.ok_or("invalid server response: missing tenant_id")?,
        host_id: resp.host_id.ok_or("invalid server response: missing host_id")?,
        host_uid: resp.host_uid.ok_or("invalid server response: missing host_uid")?,
        host_secret: resp.host_secret.ok_or("invalid server response: missing host_secret")?,
        probe_path: probe_path.to_string_lossy().to_string(),
    };
    validate_lease(&lease)?;
    let dest = env_out.unwrap_or(default_env);
    write_lease_env(dest, &lease)?;
    if !no_heartbeat {
        let hb = serde_json::json!({
            "agent_version": lease_host_version(&probe),
            "hostname": probe.hostname,
        });
        let _: Value = post_json(&format!("{}/api/agent/heartbeat", lease.api_url), &hb, Some(&lease.host_secret))?;
    }
    println!(
        "{}",
        serde_json::json!({
            "ok": true,
            "credential_path": dest.display().to_string(),
            "probe_path": probe_path.display().to_string(),
            "host_id": lease.host_id,
            "tenant_id": lease.tenant_id,
        })
    );
    Ok(())
}

fn lease_host_version(probe: &ProbeReport) -> String {
    probe.agent_version.clone()
}

fn cmd_status(env_path: &Path) -> Result<(), String> {
    let lease = match load_lease(env_path) {
        Ok(l) => l,
        Err(_) => {
            println!("Not enrolled. Run: sudo sifi-aws-agent enroll --server <NODE_BFF_ORIGIN> --token <ENROLLMENT_TOKEN>");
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
        let probe = collect_probe(&[]);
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
        let mut probe = collect_probe(&[]);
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
        };
        write_lease_env(&path, &lease).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o640);
        let loaded = parse_env_file(&path).unwrap();
        assert_eq!(loaded.host_secret, lease.host_secret);
        assert_eq!(loaded.api_url, lease.api_url);
        assert_eq!(loaded.probe_path, DEFAULT_PROBE_PATH);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn probe_schema_contains_required_host_fields() {
        let probe = collect_probe(&["nginx.service,custom.service".to_string()]);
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
}
