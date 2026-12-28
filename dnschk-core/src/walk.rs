//! The queries: the walk from a root server to the authoritative servers,
//! and the polls of the authoritative and parent-zone servers.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hickory_client::client::{Client, ClientHandle};
use hickory_client::proto::op::ResponseCode;
use hickory_client::proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_client::proto::udp::UdpClientStream;
use tokio::time::timeout;

use crate::{ParentAnswer, ParentServer, Response, ServerAnswer, net, records};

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
const DNS_PORT: u16 = 53;
const MAX_HOPS: usize = 16;
const MAX_DEPTH: u32 = 8;

/// Where progress lines go, if anywhere.
pub(crate) type Trace<'a> = Option<&'a (dyn Fn(&str) + Send + Sync)>;

macro_rules! trace {
    ($trace:expr, $($arg:tt)*) => {
        if let Some(f) = $trace { f(&format!($($arg)*)); }
    };
}

/// What the walk runs against: the internet, or in the tests a set of
/// servers on loopback (see mock.rs).
pub(crate) struct Network {
    /// Where every walk starts: name and address of each root server.
    pub(crate) roots: Vec<(String, SocketAddr)>,
    /// `None` sends each query to the address it is for. With a table, a
    /// query goes to the entry for its server's address, and a server with
    /// no entry is not queried at all, so that a test cannot reach the
    /// internet by mistake.
    pub(crate) routes: Option<HashMap<IpAddr, SocketAddr>>,
    pub(crate) timeout: Duration,
    /// Try the servers of each hop in random order.
    pub(crate) shuffle: bool,
}

impl Network {
    pub(crate) fn internet() -> Self {
        let roots = ROOT_SERVERS
            .iter()
            .map(|(label, octets)| {
                let ip = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);
                (
                    format!("{label}.root-servers.net"),
                    SocketAddr::new(IpAddr::V4(ip), DNS_PORT),
                )
            })
            .collect();
        Self { roots, routes: None, timeout: QUERY_TIMEOUT, shuffle: true }
    }

    pub(crate) fn rng(&self) -> Rng {
        if self.shuffle { Rng::new() } else { Rng(0) }
    }

    async fn query(&self, addr: SocketAddr, name: Name, qtype: RecordType) -> Result<DnsResp, String> {
        let addr = match &self.routes {
            None => addr,
            Some(routes) => *routes
                .get(&addr.ip())
                .ok_or_else(|| format!("no route to {addr}"))?,
        };
        query(addr, name, qtype).await
    }
}

/// Shuffles server lists; one made by [`Network::rng`] with shuffling off
/// leaves them as they are.
pub(crate) struct Rng(u64);
impl Rng {
    pub(crate) fn new() -> Self {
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
        if self.0 == 0 {
            return;
        }
        for i in (1..slice.len()).rev() {
            let j = (self.next() as usize) % (i + 1);
            slice.swap(i, j);
        }
    }
}

pub(crate) struct Step {
    pub(crate) server_label: String,
    pub(crate) server_addr: SocketAddr,
    pub(crate) qname: Name,
    pub(crate) qtype: RecordType,
    pub(crate) rcode: ResponseCode,
    pub(crate) aa: bool,
    pub(crate) answers: Vec<Record>,
    pub(crate) authority: Vec<Record>,
    pub(crate) additional: Vec<Record>,
    pub(crate) skipped: Vec<(String, SocketAddr, String)>,
    pub(crate) sub: Vec<(Name, Vec<Step>)>,
}

pub(crate) struct ChainResult {
    pub(crate) steps: Vec<Step>,
    pub(crate) parent_ns: Vec<Name>,
    pub(crate) parent_glue: Vec<Record>,
    pub(crate) apex_answer: Vec<Record>,
    pub(crate) auth_label: String,
    pub(crate) parent_label: String,
    // every server in the parent zone that held the delegation to the apex
    // (e.g. all .com gtld servers for example.com), with the addresses we had
    // glue for. Only the top-level (depth 0) walk's value is meaningful.
    pub(crate) parent_servers: Vec<(String, SocketAddr)>,
}

struct DnsResp {
    rcode: ResponseCode,
    aa: bool,
    answers: Vec<Record>,
    authority: Vec<Record>,
    additional: Vec<Record>,
}

async fn query(addr: SocketAddr, name: Name, qtype: RecordType) -> Result<DnsResp, String> {
    // see net.rs: an OS-chosen port and a connected socket, so that Windows
    // Firewall does not take the query for an app listening on the network.
    let connect = UdpClientStream::builder(addr, net::Provider::default())
        .with_os_port_selection(true)
        .build();
    let (mut client, bg) = Client::connect(connect).await.map_err(|e| e.to_string())?;
    let bg_handle = tokio::spawn(bg);
    let resp = client.query(name, DNSClass::IN, qtype).await;
    bg_handle.abort();
    let resp = resp.map_err(|e| e.to_string())?;
    Ok(DnsResp {
        rcode: resp.response_code(),
        aa: resp.authoritative(),
        answers: resp.answers().to_vec(),
        authority: resp.name_servers().to_vec(),
        additional: resp.additionals().to_vec(),
    })
}

pub(crate) fn extract_ns_names(records: &[Record]) -> Vec<Name> {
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

fn a_addresses(records: &[Record]) -> impl Iterator<Item = IpAddr> + '_ {
    records.iter().filter_map(|r| match r.data() {
        RData::A(a) => Some(IpAddr::V4(a.0)),
        _ => None,
    })
}

pub(crate) async fn chain_walk(
    name: Name,
    qtype: RecordType,
    rng: &mut Rng,
    depth: u32,
    net: &Network,
    trace: Trace<'_>,
) -> Result<ChainResult, String> {
    if depth > MAX_DEPTH {
        return Err(format!("max recursion depth {MAX_DEPTH} exceeded"));
    }

    let mut roots = net.roots.clone();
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
            return Err(format!("max hops {MAX_HOPS} exceeded"));
        }

        let mut chosen: Option<(String, SocketAddr, DnsResp)> = None;
        let mut skipped: Vec<(String, SocketAddr, String)> = Vec::new();

        let pad = " ".repeat(depth as usize * 2);
        trace!(
            trace,
            "{pad}> hop {} {qtype} {name}: {} candidate(s) (referral from {last_referral_label})",
            steps.len(),
            current_candidates.len(),
        );
        for (label, addr) in &current_candidates {
            if visited.contains(addr) {
                trace!(trace, "{pad}>   {label} ({addr}): already visited, skip");
                skipped.push((label.clone(), *addr, "already visited".into()));
                continue;
            }
            match timeout(net.timeout, net.query(*addr, name.clone(), qtype)).await {
                Ok(Ok(resp)) => {
                    trace!(
                        trace,
                        "{pad}>   {label} ({addr}): ok rcode={:?} aa={} ans={} auth={} add={}",
                        resp.rcode,
                        resp.aa,
                        resp.answers.len(),
                        resp.authority.len(),
                        resp.additional.len(),
                    );
                    visited.insert(*addr);
                    chosen = Some((label.clone(), *addr, resp));
                    break;
                }
                Ok(Err(e)) => {
                    trace!(trace, "{pad}>   {label} ({addr}): error: {e}");
                    skipped.push((label.clone(), *addr, format!("error: {e}")));
                }
                Err(_) => {
                    trace!(trace, "{pad}>   {label} ({addr}): timeout after {:?}", net.timeout);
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
                return Err(msg);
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
            let rcode = resp.rcode;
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
                "{server_label} returned no answer and no NS records (rcode={rcode:?})"
            ));
        }

        let glue_map = build_glue_map(&resp.additional);
        let mut next_candidates: Vec<(String, SocketAddr)> = Vec::new();
        for ns_name in &ns_names {
            if let Some(ips) = glue_map.get(ns_name) {
                for ip in ips {
                    next_candidates.push((ns_name.to_string(), SocketAddr::new(*ip, DNS_PORT)));
                }
            }
        }

        let mut sub_chains: Vec<(Name, Vec<Step>)> = Vec::new();
        if next_candidates.is_empty() {
            trace!(trace, "{pad}>   no glue from referral; resolving NS names from root");
            for ns_name in &ns_names {
                trace!(trace, "{pad}>   sub-resolve {ns_name} A");
                let result =
                    Box::pin(chain_walk(ns_name.clone(), RecordType::A, rng, depth + 1, net, trace))
                        .await;
                if let Ok(sub) = result {
                    let ip_opt = a_addresses(&sub.apex_answer).next();
                    sub_chains.push((ns_name.clone(), sub.steps));
                    if let Some(ip) = ip_opt {
                        next_candidates.push((ns_name.to_string(), SocketAddr::new(ip, DNS_PORT)));
                        break;
                    }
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

/// Queries each authoritative server (the names in `apex_ns`) for the
/// requested type, one address at a time until one answers.
pub(crate) async fn poll_auths(
    name: &Name,
    qtype: RecordType,
    chain: &ChainResult,
    apex_ns: &[Name],
    rng: &mut Rng,
    net: &Network,
    trace: Trace<'_>,
) -> Vec<ServerAnswer> {
    let mut polls: Vec<ServerAnswer> = Vec::new();

    let mut ip_map: HashMap<Name, Vec<IpAddr>> = HashMap::new();
    let last_additional = chain.steps.last().map(|s| s.additional.as_slice()).unwrap_or(&[]);
    for r in last_additional.iter().chain(&chain.parent_glue) {
        if let Some(ip @ IpAddr::V4(_)) = record_ip(r) {
            ip_map.entry(r.name().clone()).or_default().push(ip);
        }
    }

    let mut sorted_ns: Vec<Name> = apex_ns.to_vec();
    sorted_ns.sort();

    for ns_name in &sorted_ns {
        let failed = |errors: Vec<String>| ServerAnswer {
            server: ns_name.to_string(),
            response: None,
            errors,
        };
        let ips: Vec<IpAddr> = match ip_map.get(ns_name) {
            Some(v) => {
                let mut v = v.clone();
                v.sort();
                v.dedup();
                v
            }
            None => {
                match Box::pin(chain_walk(ns_name.clone(), RecordType::A, rng, 1, net, trace)).await {
                    Ok(sub) => a_addresses(&sub.apex_answer).collect(),
                    Err(e) => {
                        polls.push(failed(vec![format!("could not resolve NS address: {e}")]));
                        continue;
                    }
                }
            }
        };

        if ips.is_empty() {
            polls.push(failed(vec!["no IPs available".into()]));
            continue;
        }

        let mut shuffled = ips.clone();
        rng.shuffle(&mut shuffled);

        let mut response: Option<Response> = None;
        let mut errors: Vec<String> = Vec::new();
        for ip in &shuffled {
            let addr = SocketAddr::new(*ip, DNS_PORT);
            trace!(trace, "> poll {ns_name} {addr} {qtype}");
            match timeout(net.timeout, net.query(addr, name.clone(), qtype)).await {
                Ok(Ok(resp)) => {
                    trace!(
                        trace,
                        ">   ok rcode={:?} aa={} ans={}",
                        resp.rcode,
                        resp.aa,
                        resp.answers.len(),
                    );
                    response = Some(Response {
                        address: addr,
                        rcode: format!("{:?}", resp.rcode),
                        authoritative: resp.aa,
                        answers: records(&resp.answers),
                        authority: records(&resp.authority),
                    });
                    break;
                }
                Ok(Err(e)) => {
                    trace!(trace, ">   error: {e}");
                    errors.push(format!("{addr}: error: {e}"));
                }
                Err(_) => {
                    trace!(trace, ">   timeout after {:?}", net.timeout);
                    errors.push(format!("{addr}: timeout"));
                }
            }
        }
        polls.push(ServerAnswer { server: ns_name.to_string(), response, errors });
    }
    polls
}

/// Asks every parent-zone server for the NS delegation of `name`.
pub(crate) async fn poll_parents(
    name: &Name,
    parent_servers: &[(String, SocketAddr)],
    net: &Network,
    trace: Trace<'_>,
) -> Vec<ParentServer> {
    // one entry per address; keep the first label seen for each.
    let mut seen: HashSet<SocketAddr> = HashSet::new();
    let mut servers: Vec<(String, SocketAddr)> = Vec::new();
    for (label, addr) in parent_servers {
        if seen.insert(*addr) {
            servers.push((label.clone(), *addr));
        }
    }
    servers.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));

    let mut polls: Vec<ParentServer> = Vec::new();
    for (server, address) in servers {
        trace!(trace, "> parent {server} ({address}) NS {name}");
        let result = match timeout(net.timeout, net.query(address, name.clone(), RecordType::NS)).await
        {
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
                Ok(ParentAnswer { rcode: format!("{:?}", resp.rcode), authoritative: resp.aa, ns })
            }
            Ok(Err(e)) => Err(format!("error: {e}")),
            Err(_) => Err("timeout".into()),
        };
        polls.push(ParentServer { server, address, result });
    }
    polls
}

pub(crate) fn hop(s: &Step) -> crate::Hop {
    crate::Hop {
        server: s.server_label.clone(),
        address: s.server_addr,
        name: s.qname.to_string(),
        record_type: s.qtype.to_string(),
        rcode: format!("{:?}", s.rcode),
        authoritative: s.aa,
        answers: records(&s.answers),
        authority: records(&s.authority),
        additional: records(&s.additional),
        skipped: s
            .skipped
            .iter()
            .map(|(server, address, reason)| crate::Skipped {
                server: server.clone(),
                address: *address,
                reason: reason.clone(),
            })
            .collect(),
        sub_chains: s
            .sub
            .iter()
            .map(|(ns, steps)| crate::SubChain {
                name: ns.to_string(),
                hops: steps.iter().map(hop).collect(),
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record;
    use hickory_client::proto::rr::rdata::{A, NS};
    use std::str::FromStr;

    #[test]
    fn hop_keeps_the_records_as_text() {
        let name = Name::from_str("example.com.").unwrap();
        let ns = Record::from_rdata(name.clone(), 300, RData::NS(NS(Name::from_str("a.test.").unwrap())));
        let glue = Record::from_rdata(Name::from_str("a.test.").unwrap(), 60, RData::A(A::new(192, 0, 2, 7)));
        let h = hop(&Step {
            server_label: "tld".into(),
            server_addr: "192.0.2.1:53".parse().unwrap(),
            qname: name,
            qtype: RecordType::NS,
            rcode: ResponseCode::NoError,
            aa: false,
            answers: Vec::new(),
            authority: vec![ns],
            additional: vec![glue],
            skipped: vec![("x".into(), "192.0.2.2:53".parse().unwrap(), "timeout".into())],
            sub: Vec::new(),
        });
        assert_eq!((h.rcode.as_str(), h.record_type.as_str()), ("NoError", "NS"));
        assert_eq!(h.authority[0].to_string(), "example.com. 300 IN NS a.test.");
        assert_eq!(h.additional[0], record(&Record::from_rdata(
            Name::from_str("a.test.").unwrap(), 60, RData::A(A::new(192, 0, 2, 7)))));
        assert_eq!(h.skipped[0].reason, "timeout");
    }
}
