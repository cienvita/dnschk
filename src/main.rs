mod brief;
mod json;
mod net;
mod update;
mod verdict;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::Parser;

use hickory_client::client::{Client, ClientHandle};
use hickory_client::proto::op::ResponseCode;
use hickory_client::proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_client::proto::udp::UdpClientStream;
use tokio::time::{sleep, timeout};

const ROOT_SERVERS: &[(&str, [u8; 4])] = &[
    ("a", [198, 41, 0, 4]),
    ("b", [170, 247, 170, 2]),
    ("c", [192, 33, 4, 12]),
    ("d", [199, 7, 91, 13]),
    ("e", [192, 203, 230, 10]),
    ("f", [192, 5, 5, 241]),
    ("g", [192, 112, 36, 4]),
    ("h", [198, 97, 190, 53]),
    ("i", [192, 36, 148, 17]),
    ("j", [192, 58, 128, 30]),
    ("k", [193, 0, 14, 129]),
    ("l", [199, 7, 83, 42]),
    ("m", [202, 12, 27, 33]),
];

const QUERY_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_HOPS: usize = 16;
const MAX_DEPTH: u32 = 8;
const WAIT_INTERVAL: Duration = Duration::from_secs(5);
const EXIT_INCONSISTENT: i32 = 3;

// stdout and stderr writes that ignore errors. println! panics when the
// reader has gone away (`dnschk ... | head -1`); the checks should run to
// the end regardless, so that the exit code still reports their result.
macro_rules! say {
    ($($arg:tt)*) => {{ use std::io::Write; let _ = writeln!(std::io::stdout(), $($arg)*); }};
}
macro_rules! sayn {
    ($($arg:tt)*) => {{ use std::io::Write; let _ = write!(std::io::stdout(), $($arg)*); }};
}
macro_rules! note {
    ($($arg:tt)*) => {{ use std::io::Write; let _ = writeln!(std::io::stderr(), $($arg)*); }};
}

static VERBOSE: AtomicBool = AtomicBool::new(false);
fn verbose() -> bool {
    VERBOSE.load(Ordering::Relaxed)
}
macro_rules! vlog {
    ($($arg:tt)*) => { if verbose() { note!($($arg)*); } };
}

static JSON: AtomicBool = AtomicBool::new(false);
fn json_mode() -> bool {
    JSON.load(Ordering::Relaxed)
}
// the detailed text report, printed with -v; silent in JSON mode, where
// stdout is one document. Without -v the report comes from brief.rs.
macro_rules! out {
    ($($arg:tt)*) => { if verbose() && !json_mode() { say!($($arg)*); } };
}

struct Rng(u64);
impl Rng {
    fn new() -> Self {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E3779B97F4A7C15);
        Self(seed.max(1))
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = (self.next() as usize) % (i + 1);
            slice.swap(i, j);
        }
    }
}

fn parse_record_type(s: &str) -> Result<RecordType, String> {
    let up = s.to_ascii_uppercase();
    RecordType::from_str(&up).map_err(|_| format!("unknown record type '{s}'"))
}

fn parse_name(s: &str) -> Result<Name, String> {
    Name::from_str(s).map_err(|e| e.to_string())
}

const AFTER_HELP: &str = "Exit codes: 0 success, 1 the chain walk failed, 2 bad usage, \
                          3 a --strict check failed.";

const AFTER_LONG_HELP: &str = "\
Examples:
  dnschk example.com
      A records from every authoritative server
  dnschk example.com MX
      another record type
  dnschk -n example.com NS
      after changing nameservers at the registrar
  dnschk -v example.com
      every response in full
  dnschk --strict example.com
      exit 3 unless all servers answer and agree
  dnschk --expect 192.0.2.7 example.com
      exit 3 unless every server returns 192.0.2.7
  dnschk --wait=600 --expect 192.0.2.7 example.com && ./deploy.sh
      block until the new record is served everywhere
  dnschk --json example.com | jq -e '.problems == []'
      machine-readable verdict

Output:
  The report goes to stdout: the servers the walk went through, then each
  authoritative server with the record data it returned, then one line
  saying how many answered and whether they agree. Progress (-v), --wait
  retries and failed --strict checks go to stderr.

  Servers that all still serve an old value agree with each other. To check
  that a change has arrived, name the new value with --expect.

JSON (--json): one document on stdout.
  name, type      what was asked
  chain[]         the walk from a root server: server, address, rcode,
                  authoritative, answers[], referral (zone referred to),
                  skipped[] (servers that failed before this one answered)
  delegation      parent {server, ns[]}, apex {server, ns[]}, match;
                  apex and match are null if the name is not a zone apex
  parent_check    null without -n, else agree and servers[] {server,
                  address, ns[] or error}
  servers[]       each authoritative server: server, address, rcode,
                  authoritative, answers[] {name, ttl, type, data}, soa
                  (set for an empty answer), errors[]; address, rcode and
                  answers are null if the server did not answer
  problems[]      failed --strict checks as text, listed with or without
                  --strict; empty means a clean result
  error           present instead of chain, delegation, parent_check and
                  servers when the chain walk failed

Exit codes:
  0  success (with --strict, --expect or --wait: every check passed)
  1  the chain walk failed, e.g. the domain does not exist
  2  bad usage
  3  a --strict check failed (with --wait: still failing at the time limit)";

/// Walk DNS delegation from a root server to the authoritative servers and
/// query each authoritative server directly, bypassing resolver caches.
/// Useful for verifying a record right after changing it.
///
/// Every query goes straight to a root, TLD or authoritative server picked
/// from the previous referral, so no resolver cache sits between you and the
/// authoritative answer. Nothing is cached between runs either.
#[derive(Parser, Debug)]
#[command(
    name = "dnschk",
    version,
    arg_required_else_help = true,
    max_term_width = 80,
    after_help = AFTER_HELP,
    after_long_help = AFTER_LONG_HELP
)]
struct Cli {
    /// Domain name to check
    #[arg(value_parser = parse_name, required_unless_present = "update")]
    domain: Option<Name>,

    /// Record type: A, AAAA, NS, MX, TXT, CNAME, SOA, PTR, SRV, CAA, ...
    ///
    /// Case does not matter. ANY is accepted, but most servers refuse it
    /// (RFC 8482).
    #[arg(value_name = "TYPE", default_value = "A", value_parser = parse_record_type)]
    qtype: RecordType,

    /// Print every response in full and log each server attempt to stderr
    ///
    /// Replaces the short report with the referral lists, glue records,
    /// TTLs, server addresses and response codes of every query.
    #[arg(short, long)]
    verbose: bool,

    /// Also check that every parent-zone server gives the same NS delegation
    ///
    /// Queries each server of the parent zone (e.g. all 13 .com servers) for
    /// the NS records of the domain. Useful right after changing nameservers
    /// at the registrar. Parent servers that do not respond are reported but
    /// do not fail --strict; servers that disagree do.
    #[arg(short = 'n', long)]
    parent_ns: bool,

    /// Print the result as one JSON document on stdout
    ///
    /// The fields are described at the end of this help.
    #[arg(long)]
    json: bool,

    /// Exit 3 unless every authoritative server answers and all agree
    ///
    /// The checks: every authoritative server answered; all returned the
    /// same records; the parent's NS set equals the apex NS set; with -n,
    /// the parent-zone servers agree. Each failed check is named on stderr.
    #[arg(long)]
    strict: bool,

    /// Also require every server to return VALUE; implies --strict
    ///
    /// VALUE is the record data as the report prints it, e.g. 192.0.2.7 or
    /// '10 mail.example.com'. Host names match without case and without the
    /// trailing dot; TXT data must match exactly.
    #[arg(long, value_name = "VALUE", allow_hyphen_values = true)]
    expect: Option<String>,

    /// Retry until the --strict checks pass; implies --strict
    ///
    /// Repeats the whole check every 5 s for up to SECS seconds (300 if no
    /// value is given; the = is required). A failed chain walk is retried
    /// too. The reason for each retry goes to stderr, the report of the last
    /// attempt to stdout.
    #[arg(
        long,
        value_name = "SECS",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "300"
    )]
    wait: Option<u64>,

    /// Replace this binary with the latest GitHub release
    #[arg(long, exclusive = true)]
    update: bool,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if cli.update {
        if let Err(e) = update::run() {
            note!("update failed: {e}");
            process::exit(1);
        }
        return;
    }
    VERBOSE.store(cli.verbose, Ordering::Relaxed);
    JSON.store(cli.json, Ordering::Relaxed);
    let name = cli.domain.expect("clap requires a domain unless --update is given");
    let qtype = cli.qtype;
    let check_parents = cli.parent_ns;
    let expect = cli.expect;
    let wait = cli.wait.map(Duration::from_secs);
    let strict = cli.strict || expect.is_some() || wait.is_some();

    let mut rng = Rng::new();
    let started = Instant::now();
    let deadline = wait.map(|w| started + w);

    loop {
        let result = check(&name, qtype, check_parents, &mut rng).await;
        let problems = match &result {
            Ok(r) => verdict::problems(
                qtype,
                &r.chain,
                r.parent_polls.as_deref(),
                &r.auth_polls,
                expect.as_deref(),
            ),
            Err(e) => vec![format!("chain failed: {}", e.lines().next().unwrap_or(""))],
        };

        if let (false, Some(deadline)) = (problems.is_empty(), deadline) {
            let now = Instant::now();
            if now < deadline {
                note!(
                    "waiting ({}s): {}",
                    started.elapsed().as_secs(),
                    problems.join("; ")
                );
                sleep(WAIT_INTERVAL.min(deadline - now)).await;
                continue;
            }
        }

        let r = match result {
            Ok(r) => r,
            Err(e) => {
                if json_mode() {
                    let mut report = json::failure(&name, qtype, &e);
                    report["problems"] = serde_json::json!(problems);
                    say!("{report}");
                }
                note!("chain failed: {e}");
                process::exit(1);
            }
        };
        if json_mode() {
            let mut report =
                json::report(&name, qtype, &r.chain, r.parent_polls.as_deref(), &r.auth_polls);
            report["problems"] = serde_json::json!(problems);
            say!("{report}");
        } else if !verbose() {
            sayn!(
                "{}",
                brief::report(&name, qtype, &r.chain, r.parent_polls.as_deref(), &r.auth_polls)
            );
        }
        if strict && !problems.is_empty() {
            for p in &problems {
                note!("strict: {p}");
            }
            if wait.is_some() {
                note!("gave up after {}s", started.elapsed().as_secs());
            }
            process::exit(EXIT_INCONSISTENT);
        }
        return;
    }
}

/// The result of one full check: the chain walk and both sets of polls.
struct Report {
    chain: ChainResult,
    parent_polls: Option<Vec<ParentPoll>>,
    auth_polls: Vec<AuthPoll>,
}

/// Walks the chain and polls the servers once. `Err` is a failed chain walk.
async fn check(
    name: &Name,
    qtype: RecordType,
    check_parents: bool,
    rng: &mut Rng,
) -> Result<Report, String> {
    out!("== phase 1: walk delegation chain (NS {name}) ==");
    out!();
    let chain = chain_walk(name.clone(), RecordType::NS, rng, 0)
        .await
        .map_err(|e| e.to_string())?;
    print_query_trace(&chain.steps);
    out!();
    print_steps(&chain.steps, 0);

    let parent_ns_set: HashSet<&Name> = chain.parent_ns.iter().collect();
    let apex_answer_ns: Vec<Name> = chain
        .apex_answer
        .iter()
        .filter_map(|r| match r.data() {
            RData::NS(ns) => Some(ns.0.clone()),
            _ => None,
        })
        .collect();
    let nodata_at_auth = chain.apex_answer.is_empty();
    let apex_ns: Vec<Name> = if apex_answer_ns.is_empty() {
        chain.parent_ns.clone()
    } else {
        apex_answer_ns
    };
    let apex_ns_set: HashSet<&Name> = apex_ns.iter().collect();

    if nodata_at_auth {
        out!(
            "note: queried name is not a zone apex; using parent's delegation NS ({}) as the authoritative set",
            chain.parent_label
        );
        out!();
    } else if parent_ns_set != apex_ns_set {
        out!("note: parent delegation NS set differs from apex NS RRset");
        out!("  parent ({}):", chain.parent_label);
        let mut parent_sorted: Vec<&Name> = parent_ns_set.iter().copied().collect();
        parent_sorted.sort();
        for n in parent_sorted {
            out!("    {n}");
        }
        out!("  apex (from {}):", chain.auth_label);
        let mut apex_sorted: Vec<&Name> = apex_ns_set.iter().copied().collect();
        apex_sorted.sort();
        for n in apex_sorted {
            out!("    {n}");
        }
        out!();
    }

    let mut parent_polls: Option<Vec<ParentPoll>> = None;
    if check_parents {
        let parent_zone = name.base_name();
        out!(
            "== parent-zone check: NS {name} across all {parent_zone} servers =="
        );
        out!();
        parent_polls = Some(poll_parents(name, &chain.parent_servers).await);
    }

    out!("== phase 2: query each authoritative server ({qtype} {name}) ==");
    out!();
    let auth_polls = poll_auths(name, qtype, &chain, &apex_ns, rng).await;

    Ok(Report { chain, parent_polls, auth_polls })
}

struct Step {
    server_label: String,
    server_addr: SocketAddr,
    qname: Name,
    qtype: RecordType,
    rcode: ResponseCode,
    aa: bool,
    answers: Vec<Record>,
    authority: Vec<Record>,
    additional: Vec<Record>,
    skipped: Vec<(String, SocketAddr, String)>,
    sub: Vec<(Name, Vec<Step>)>,
}

struct ChainResult {
    steps: Vec<Step>,
    parent_ns: Vec<Name>,
    parent_glue: Vec<Record>,
    apex_answer: Vec<Record>,
    auth_label: String,
    parent_label: String,
    // every server in the parent zone that held the delegation to the apex
    // (e.g. all .com gtld servers for example.com), with the addresses we had
    // glue for. Only the top-level (depth 0) walk's value is meaningful.
    parent_servers: Vec<(String, SocketAddr)>,
}

struct DnsResp {
    rcode: ResponseCode,
    aa: bool,
    answers: Vec<Record>,
    authority: Vec<Record>,
    additional: Vec<Record>,
}

/// Outcome of querying one authoritative server in phase 2.
struct AuthPoll {
    ns: Name,
    response: Option<(SocketAddr, DnsResp)>,
    errors: Vec<String>,
}

/// Outcome of querying one parent-zone server for the delegation.
struct ParentPoll {
    label: String,
    addr: SocketAddr,
    result: Result<ParentNs, String>,
}

struct ParentNs {
    rcode: ResponseCode,
    aa: bool,
    // sorted and deduplicated
    ns: Vec<String>,
}

async fn query(
    addr: SocketAddr,
    name: Name,
    qtype: RecordType,
) -> Result<DnsResp, Box<dyn std::error::Error + Send + Sync>> {
    // see net.rs: an OS-chosen port and a connected socket, so that Windows
    // Firewall does not take the query for an app listening on the network.
    let connect = UdpClientStream::builder(addr, net::Provider::default())
        .with_os_port_selection(true)
        .build();
    let (mut client, bg) = Client::connect(connect).await?;
    let bg_handle = tokio::spawn(bg);
    let resp = client.query(name, DNSClass::IN, qtype).await?;
    bg_handle.abort();
    Ok(DnsResp {
        rcode: resp.response_code(),
        aa: resp.authoritative(),
        answers: resp.answers().to_vec(),
        authority: resp.name_servers().to_vec(),
        additional: resp.additionals().to_vec(),
    })
}

fn extract_ns_names(records: &[Record]) -> Vec<Name> {
    records
        .iter()
        .filter_map(|r| match r.data() {
            RData::NS(ns) => Some(ns.0.clone()),
            _ => None,
        })
        .collect()
}

fn record_ip(r: &Record) -> Option<IpAddr> {
    match r.data() {
        RData::A(a) => Some(IpAddr::V4(a.0)),
        RData::AAAA(a) => Some(IpAddr::V6(a.0)),
        _ => None,
    }
}

fn build_glue_map(records: &[Record]) -> HashMap<Name, Vec<IpAddr>> {
    let mut m: HashMap<Name, Vec<IpAddr>> = HashMap::new();
    for r in records {
        if let Some(ip @ IpAddr::V4(_)) = record_ip(r) {
            m.entry(r.name().clone()).or_default().push(ip);
        }
    }
    m
}

async fn chain_walk(
    name: Name,
    qtype: RecordType,
    rng: &mut Rng,
    depth: u32,
) -> Result<ChainResult, Box<dyn std::error::Error + Send + Sync>> {
    if depth > MAX_DEPTH {
        return Err(format!("max recursion depth {MAX_DEPTH} exceeded").into());
    }

    let mut roots: Vec<(String, SocketAddr)> = ROOT_SERVERS
        .iter()
        .map(|(label, octets)| {
            let ip = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);
            (
                format!("{label}.root-servers.net"),
                SocketAddr::new(IpAddr::V4(ip), 53),
            )
        })
        .collect();
    rng.shuffle(&mut roots);

    let mut current_candidates = roots;
    let mut steps: Vec<Step> = Vec::new();
    let mut visited: HashSet<SocketAddr> = HashSet::new();
    // candidate set of the most recent referral hop, i.e. the servers of the
    // parent zone that delegate to the apex. Seeded with the roots in case the
    // first hop answers directly.
    let mut parent_servers: Vec<(String, SocketAddr)> = current_candidates.clone();
    let mut last_referral_authority: Vec<Record> = Vec::new();
    let mut last_referral_additional: Vec<Record> = Vec::new();
    let mut last_referral_label: String = String::from("(none)");

    loop {
        if steps.len() >= MAX_HOPS {
            return Err(format!("max hops {MAX_HOPS} exceeded").into());
        }

        let mut chosen: Option<(String, SocketAddr, DnsResp)> = None;
        let mut skipped: Vec<(String, SocketAddr, String)> = Vec::new();

        let pad = " ".repeat(depth as usize * 2);
        vlog!(
            "{pad}> hop {} {qtype} {name}: {} candidate(s) (referral from {last_referral_label})",
            steps.len(),
            current_candidates.len(),
        );
        for (label, addr) in &current_candidates {
            if visited.contains(addr) {
                vlog!("{pad}>   {label} ({addr}): already visited, skip");
                skipped.push((label.clone(), *addr, "already visited".into()));
                continue;
            }
            match timeout(QUERY_TIMEOUT, query(*addr, name.clone(), qtype)).await {
                Ok(Ok(resp)) => {
                    vlog!(
                        "{pad}>   {label} ({addr}): ok rcode={:?} aa={} ans={} auth={} add={}",
                        resp.rcode, resp.aa, resp.answers.len(), resp.authority.len(), resp.additional.len(),
                    );
                    visited.insert(*addr);
                    chosen = Some((label.clone(), *addr, resp));
                    break;
                }
                Ok(Err(e)) => {
                    vlog!("{pad}>   {label} ({addr}): error: {e}");
                    skipped.push((label.clone(), *addr, format!("error: {e}")));
                }
                Err(_) => {
                    vlog!("{pad}>   {label} ({addr}): timeout after {:?}", QUERY_TIMEOUT);
                    skipped.push((label.clone(), *addr, "timeout".into()));
                }
            }
        }

        let (server_label, server_addr, resp) = match chosen {
            Some(t) => t,
            None => {
                let mut msg = format!(
                    "hop {} failed: no usable response from any of {} candidate(s) for {} {} (referral from {})",
                    steps.len(),
                    current_candidates.len(),
                    qtype,
                    name,
                    last_referral_label,
                );
                for (label, addr, reason) in &skipped {
                    msg.push_str(&format!("\n  {label} ({addr}): {reason}"));
                }
                let tried: HashSet<String> = current_candidates
                    .iter()
                    .map(|(label, _)| label.clone())
                    .collect();
                let untried: Vec<String> = extract_ns_names(&last_referral_authority)
                    .into_iter()
                    .map(|n| n.to_string())
                    .filter(|n| !tried.contains(n))
                    .collect();
                if !untried.is_empty() {
                    msg.push_str(&format!(
                        "\n  {} other NS in referral not tried (no usable address): {}",
                        untried.len(),
                        untried.join(", "),
                    ));
                }
                return Err(msg.into());
            }
        };

        let answers_present = !resp.answers.is_empty();

        if answers_present {
            steps.push(Step {
                server_label: server_label.clone(),
                server_addr,
                qname: name.clone(),
                qtype,
                rcode: resp.rcode,
                aa: resp.aa,
                answers: resp.answers.clone(),
                authority: resp.authority.clone(),
                additional: resp.additional.clone(),
                skipped,
                sub: Vec::new(),
            });
            return Ok(ChainResult {
                steps,
                parent_ns: extract_ns_names(&last_referral_authority),
                parent_glue: last_referral_additional,
                apex_answer: resp.answers,
                auth_label: server_label,
                parent_label: last_referral_label,
                parent_servers,
            });
        }

        let ns_names = extract_ns_names(&resp.authority);
        if ns_names.is_empty() {
            let is_nodata = resp.aa
                && resp.rcode == ResponseCode::NoError
                && !last_referral_authority.is_empty();
            steps.push(Step {
                server_label: server_label.clone(),
                server_addr,
                qname: name.clone(),
                qtype,
                rcode: resp.rcode,
                aa: resp.aa,
                answers: resp.answers,
                authority: resp.authority,
                additional: resp.additional,
                skipped,
                sub: Vec::new(),
            });
            if is_nodata {
                return Ok(ChainResult {
                    steps,
                    parent_ns: extract_ns_names(&last_referral_authority),
                    parent_glue: last_referral_additional,
                    apex_answer: Vec::new(),
                    auth_label: server_label,
                    parent_label: last_referral_label,
                    parent_servers,
                });
            }
            return Err(format!(
                "{server_label} returned no answer and no NS records (rcode={:?})",
                steps.last().unwrap().rcode
            )
            .into());
        }

        let glue_map = build_glue_map(&resp.additional);
        let mut next_candidates: Vec<(String, SocketAddr)> = Vec::new();
        for ns_name in &ns_names {
            if let Some(ips) = glue_map.get(ns_name) {
                for ip in ips {
                    next_candidates.push((ns_name.to_string(), SocketAddr::new(*ip, 53)));
                }
            }
        }

        let mut sub_chains: Vec<(Name, Vec<Step>)> = Vec::new();
        if next_candidates.is_empty() {
            vlog!("{pad}>   no glue from referral; resolving NS names from root");
            for ns_name in &ns_names {
                vlog!("{pad}>   sub-resolve {ns_name} A");
                let result =
                    Box::pin(chain_walk(ns_name.clone(), RecordType::A, rng, depth + 1)).await;
                match result {
                    Ok(sub) => {
                        let ip_opt = sub
                            .apex_answer
                            .iter()
                            .find_map(|r| match r.data() {
                                RData::A(a) => Some(IpAddr::V4(a.0)),
                                _ => None,
                            });
                        sub_chains.push((ns_name.clone(), sub.steps));
                        if let Some(ip) = ip_opt {
                            next_candidates.push((
                                ns_name.to_string(),
                                SocketAddr::new(ip, 53),
                            ));
                            break;
                        }
                    }
                    Err(_) => continue,
                }
            }
        }

        rng.shuffle(&mut next_candidates);

        // the servers we just queried at this referral hop are the parent zone's
        // server set; capture them before current_candidates is reassigned.
        parent_servers = current_candidates.clone();
        last_referral_authority = resp.authority.clone();
        last_referral_additional = resp.additional.clone();
        last_referral_label = server_label.clone();

        steps.push(Step {
            server_label,
            server_addr,
            qname: name.clone(),
            qtype,
            rcode: resp.rcode,
            aa: resp.aa,
            answers: resp.answers,
            authority: resp.authority,
            additional: resp.additional,
            skipped,
            sub: sub_chains,
        });

        if next_candidates.is_empty() {
            return Err("could not resolve any next-hop NS to an IP".into());
        }
        current_candidates = next_candidates;
    }
}

async fn poll_auths(
    name: &Name,
    qtype: RecordType,
    chain: &ChainResult,
    apex_ns: &[Name],
    rng: &mut Rng,
) -> Vec<AuthPoll> {
    let mut polls: Vec<AuthPoll> = Vec::new();
    if apex_ns.is_empty() {
        out!("(no apex NS records returned; nothing to poll)");
        return polls;
    }

    let mut ip_map: HashMap<Name, Vec<IpAddr>> = HashMap::new();
    for r in chain.steps.last().map(|s| s.additional.as_slice()).unwrap_or(&[]) {
        if let Some(ip @ IpAddr::V4(_)) = record_ip(r) {
            ip_map.entry(r.name().clone()).or_default().push(ip);
        }
    }
    for r in &chain.parent_glue {
        if let Some(ip @ IpAddr::V4(_)) = record_ip(r) {
            ip_map.entry(r.name().clone()).or_default().push(ip);
        }
    }

    let mut sorted_ns: Vec<Name> = apex_ns.to_vec();
    sorted_ns.sort();

    for ns_name in &sorted_ns {
        let ips: Vec<IpAddr> = match ip_map.get(ns_name) {
            Some(v) => {
                let mut v = v.clone();
                v.sort();
                v.dedup();
                v
            }
            None => match Box::pin(chain_walk(ns_name.clone(), RecordType::A, rng, 1)).await {
                Ok(sub) => sub
                    .apex_answer
                    .iter()
                    .filter_map(|r| match r.data() {
                        RData::A(a) => Some(IpAddr::V4(a.0)),
                        _ => None,
                    })
                    .collect(),
                Err(e) => {
                    out!("[{ns_name}] could not resolve NS address: {e}");
                    out!();
                    polls.push(AuthPoll {
                        ns: ns_name.clone(),
                        response: None,
                        errors: vec![format!("could not resolve NS address: {e}")],
                    });
                    continue;
                }
            },
        };

        if ips.is_empty() {
            out!("[{ns_name}] no IPs available");
            out!();
            polls.push(AuthPoll {
                ns: ns_name.clone(),
                response: None,
                errors: vec!["no IPs available".into()],
            });
            continue;
        }

        let mut shuffled = ips.clone();
        rng.shuffle(&mut shuffled);

        let mut response: Option<(SocketAddr, DnsResp)> = None;
        let mut errors: Vec<String> = Vec::new();
        for ip in &shuffled {
            let addr = SocketAddr::new(*ip, 53);
            vlog!("> poll {ns_name} {addr} {qtype}");
            match timeout(QUERY_TIMEOUT, query(addr, name.clone(), qtype)).await {
                Ok(Ok(resp)) => {
                    vlog!(
                        ">   ok rcode={:?} aa={} ans={}",
                        resp.rcode, resp.aa, resp.answers.len(),
                    );
                    print_auth_response(ns_name, addr, qtype, &resp);
                    response = Some((addr, resp));
                    break;
                }
                Ok(Err(e)) => {
                    vlog!(">   error: {e}");
                    errors.push(format!("{addr}: error: {e}"));
                }
                Err(_) => {
                    vlog!(">   timeout after {:?}", QUERY_TIMEOUT);
                    errors.push(format!("{addr}: timeout"));
                }
            }
        }
        if response.is_none() {
            out!("[{ns_name}] all addresses failed:");
            for e in &errors {
                out!("  {e}");
            }
        }
        out!();
        polls.push(AuthPoll {
            ns: ns_name.clone(),
            response,
            errors,
        });
    }
    polls
}

async fn poll_parents(name: &Name, parent_servers: &[(String, SocketAddr)]) -> Vec<ParentPoll> {
    if parent_servers.is_empty() {
        out!("(no parent-zone servers captured; nothing to check)");
        out!();
        return Vec::new();
    }

    // one entry per address; keep the first label seen for each.
    let mut seen: HashSet<SocketAddr> = HashSet::new();
    let mut servers: Vec<(String, SocketAddr)> = Vec::new();
    for (label, addr) in parent_servers {
        if seen.insert(*addr) {
            servers.push((label.clone(), *addr));
        }
    }
    servers.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));

    let mut polls: Vec<ParentPoll> = Vec::new();
    for (label, addr) in servers {
        vlog!("> parent {label} ({addr}) NS {name}");
        match timeout(QUERY_TIMEOUT, query(addr, name.clone(), RecordType::NS)).await {
            Ok(Ok(resp)) => {
                // a parent server delegates rather than answering, so the NS
                // RRset lives in the authority section; include answers too in
                // case the server is also authoritative for the zone.
                let mut ns: Vec<String> = extract_ns_names(&resp.answers)
                    .into_iter()
                    .chain(extract_ns_names(&resp.authority))
                    .map(|n| n.to_string())
                    .collect();
                ns.sort();
                ns.dedup();
                let aa = if resp.aa { " AA" } else { "" };
                out!(
                    "[{label} {addr}] rcode={:?}{aa} {} NS record(s)",
                    resp.rcode,
                    ns.len()
                );
                if ns.is_empty() {
                    out!("  (no NS records)");
                } else {
                    for n in &ns {
                        out!("  {n}");
                    }
                }
                polls.push(ParentPoll {
                    label,
                    addr,
                    result: Ok(ParentNs { rcode: resp.rcode, aa: resp.aa, ns }),
                });
            }
            Ok(Err(e)) => {
                out!("[{label} {addr}] error: {e}");
                polls.push(ParentPoll { label, addr, result: Err(format!("error: {e}")) });
            }
            Err(_) => {
                out!("[{label} {addr}] timeout");
                polls.push(ParentPoll { label, addr, result: Err("timeout".into()) });
            }
        }
        out!();
    }

    let answered = polls.iter().filter(|p| p.result.is_ok()).count();
    let failed = polls.len() - answered;
    let distinct = distinct_ns_sets(&polls);

    match distinct.len() {
        0 => out!("no parent-zone server returned an NS set"),
        1 => out!(
            "all {answered} responding parent-zone server(s) agree on the NS set ({} record(s))",
            distinct.iter().next().map(|s| s.len()).unwrap_or(0)
        ),
        n => {
            out!("parent-zone servers DISAGREE on the NS set ({n} distinct answers):");
            for p in &polls {
                if let Ok(r) = &p.result {
                    out!("  {}: {}", p.label, r.ns.join(", "));
                }
            }
        }
    }
    if failed > 0 {
        out!("({failed} parent-zone server(s) did not respond)");
    }
    out!();
    polls
}

fn distinct_ns_sets(polls: &[ParentPoll]) -> HashSet<&Vec<String>> {
    polls
        .iter()
        .filter_map(|p| p.result.as_ref().ok().map(|r| &r.ns))
        .collect()
}

fn print_auth_response(ns_name: &Name, addr: SocketAddr, qtype: RecordType, resp: &DnsResp) {
    let aa = if resp.aa { " AA" } else { "" };
    out!("[{ns_name} {addr}] {qtype} rcode={:?}{aa}", resp.rcode);
    if !resp.answers.is_empty() {
        for r in &resp.answers {
            out!("  {r}");
        }
    } else {
        out!("  (no answer)");
        for r in &resp.authority {
            if matches!(r.data(), RData::SOA(_)) {
                out!("  SOA: {r}");
            }
        }
    }
}

fn classify_step(s: &Step) -> &'static str {
    if !s.answers.is_empty() {
        "ANSWER"
    } else if s.authority.iter().any(|r| matches!(r.data(), RData::NS(_))) {
        "referral"
    } else {
        "no-data"
    }
}

fn print_query_trace(steps: &[Step]) {
    out!("queries made ({}):", steps.len());
    for (i, s) in steps.iter().enumerate() {
        let aa = if s.aa { " AA" } else { "" };
        let kind = classify_step(s);
        out!(
            "  {i}. {} ({}) -> {} rcode={:?}{aa}",
            s.server_label, s.server_addr, kind, s.rcode
        );
        for (label, addr, why) in &s.skipped {
            out!("       fallback past {label} ({addr}): {why}");
        }
    }
}

fn print_steps(steps: &[Step], indent: usize) {
    let pad = " ".repeat(indent);
    for (i, s) in steps.iter().enumerate() {
        let aa = if s.aa { " AA" } else { "" };
        out!(
            "{pad}[{i}] queried {} ({}) for {} {}  rcode={:?}{aa}",
            s.server_label, s.server_addr, s.qname, s.qtype, s.rcode
        );
        for (label, addr, why) in &s.skipped {
            out!("{pad}    (failed over from {label} {addr}: {why})");
        }
        if !s.answers.is_empty() {
            out!("{pad}  ANSWER (records returned by this server):");
            for r in &s.answers {
                out!("{pad}    {r}");
            }
        }
        if !s.authority.is_empty() {
            out!(
                "{pad}  AUTHORITY (referral list returned by this server, not queried):"
            );
            for r in &s.authority {
                out!("{pad}    {r}");
            }
        }
        if !s.additional.is_empty() {
            out!(
                "{pad}  ADDITIONAL (glue records returned by this server, not queried):"
            );
            for r in &s.additional {
                out!("{pad}    {r}");
            }
        }
        for (ns, sub_steps) in &s.sub {
            out!("{pad}  -- no glue for {ns}, resolving from root --");
            print_steps(sub_steps, indent + 4);
        }
        out!();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("dnschk").chain(args.iter().copied()))
    }

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn positionals_and_flags_in_any_order() {
        let c = parse(&["example.com"]).unwrap();
        assert_eq!(c.domain.unwrap().to_string(), "example.com");
        assert_eq!(c.qtype, RecordType::A);
        assert!(!c.verbose && !c.parent_ns && !c.json && !c.strict);

        let c = parse(&["-vn", "example.com", "mx", "--json"]).unwrap();
        assert_eq!(c.qtype, RecordType::MX);
        assert!(c.verbose && c.parent_ns && c.json);
    }

    #[test]
    fn wait_takes_an_optional_value_with_equals() {
        assert_eq!(parse(&["example.com"]).unwrap().wait, None);
        // a bare --wait must not swallow the domain.
        let c = parse(&["--wait", "example.com"]).unwrap();
        assert_eq!((c.wait, c.domain.is_some()), (Some(300), true));
        assert_eq!(parse(&["--wait=60", "example.com"]).unwrap().wait, Some(60));
        assert!(parse(&["--wait=soon", "example.com"]).is_err());
    }

    #[test]
    fn expect_takes_either_form() {
        let spaced = parse(&["--expect", "192.0.2.7", "example.com"]).unwrap();
        let joined = parse(&["example.com", "--expect=192.0.2.7"]).unwrap();
        assert_eq!(spaced.expect.as_deref(), Some("192.0.2.7"));
        assert_eq!(joined.expect.as_deref(), Some("192.0.2.7"));
    }

    #[test]
    fn rejects_bad_input() {
        assert!(parse(&["--foo", "example.com"]).is_err());
        assert!(parse(&["example.com", "NOPE"]).is_err());
        assert!(parse(&["example.com", "A", "extra"]).is_err());
        assert!(parse(&[]).is_err());
        assert!(parse(&["--update"]).unwrap().update);
        assert!(parse(&["--update", "example.com"]).is_err());
    }
}
