//! Tests of the whole check against DNS servers on loopback, so that they
//! need no network and send nothing to the real root, TLD or authoritative
//! servers. A few tests against the real ones are in tests/live.rs.
//!
//! Each [`Zone`] is what one server knows. [`World::serve`] starts a server
//! for it on 127.0.0.1 and an OS-chosen port, and routes the address the
//! zone data gives that server (a documentation address such as 192.0.2.1)
//! to it. The check sees only the documentation addresses.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use hickory_client::proto::op::{Message, MessageType, ResponseCode};
use hickory_client::proto::rr::rdata::{A, AAAA, CNAME, MX, NS, SOA, TXT};
use hickory_client::proto::rr::{Name, RData, Record, RecordType};
use tokio::net::UdpSocket;

use crate::walk::Network;
use crate::{Error, Options, Report, check_on};

// long enough for a loaded CI runner to answer over loopback, short enough
// that the tests with a dead server stay quick.
const TIMEOUT: Duration = Duration::from_millis(750);
const TTL: u32 = 300;

fn name(s: &str) -> Name {
    Name::from_str(s).unwrap()
}

fn rr(owner: &str, data: RData) -> Record {
    Record::from_rdata(name(owner), TTL, data)
}

#[derive(Clone, Copy, PartialEq)]
enum Fault {
    /// Never replies.
    Silent,
    /// Replies REFUSED to everything, like a server that does not serve the zone.
    Refused,
}

/// What one server knows: the records it is authoritative for and the zones
/// it delegates.
#[derive(Clone)]
struct Zone {
    origin: Name,
    records: Vec<Record>,
    /// Delegated zone, its NS records, and the glue for them.
    delegations: Vec<(Name, Vec<Record>, Vec<Record>)>,
    /// Answer an NS query with the records alone, as Cloudflare's servers
    /// do, not with the servers' addresses in the additional section.
    bare: bool,
    fault: Option<Fault>,
}

struct Reply {
    rcode: ResponseCode,
    authoritative: bool,
    answers: Vec<Record>,
    authority: Vec<Record>,
    additional: Vec<Record>,
}

impl Zone {
    fn new(origin: &str) -> Self {
        Self { origin: name(origin), records: Vec::new(), delegations: Vec::new(), bare: false, fault: None }
    }

    fn with(mut self, owner: &str, data: RData) -> Self {
        self.records.push(rr(owner, data));
        self
    }
    fn a(self, owner: &str, ip: &str) -> Self {
        self.with(owner, RData::A(A(ip.parse().unwrap())))
    }
    fn aaaa(self, owner: &str, ip: &str) -> Self {
        self.with(owner, RData::AAAA(AAAA(ip.parse().unwrap())))
    }
    fn ns(self, owner: &str, server: &str) -> Self {
        self.with(owner, RData::NS(NS(name(server))))
    }
    fn cname(self, owner: &str, target: &str) -> Self {
        self.with(owner, RData::CNAME(CNAME(name(target))))
    }
    fn mx(self, owner: &str, preference: u16, exchange: &str) -> Self {
        self.with(owner, RData::MX(MX::new(preference, name(exchange))))
    }
    fn txt(self, owner: &str, text: &str) -> Self {
        self.with(owner, RData::TXT(TXT::new(vec![text.to_string()])))
    }

    /// Delegates `zone` to `servers`: name and glue address of each, with
    /// `""` for a server the referral carries no address for. As in real
    /// referrals, each address comes with an IPv6 one, which no test server
    /// listens on: the check must not try it.
    fn delegate(mut self, zone: &str, servers: &[(&str, &str)]) -> Self {
        let ns = servers.iter().map(|(server, _)| rr(zone, RData::NS(NS(name(server))))).collect();
        let glue = servers
            .iter()
            .filter(|(_, ip)| !ip.is_empty())
            .flat_map(|(server, ip)| {
                let v4: std::net::Ipv4Addr = ip.parse().unwrap();
                let v6 = format!("2001:db8::{}", v4.octets()[3]).parse().unwrap();
                [rr(server, RData::AAAA(AAAA(v6))), rr(server, RData::A(A(v4)))]
            })
            .collect();
        self.delegations.push((name(zone), ns, glue));
        self
    }

    /// Drops every record at `owner`.
    fn without(mut self, owner: &str) -> Self {
        let owner = name(owner);
        self.records.retain(|r| r.name() != &owner);
        self
    }

    fn bare(mut self) -> Self {
        self.bare = true;
        self
    }

    fn faulty(mut self, fault: Fault) -> Self {
        self.fault = Some(fault);
        self
    }

    fn find(&self, owner: &Name, record_type: RecordType) -> Vec<Record> {
        self.records
            .iter()
            .filter(|r| r.name() == owner && r.record_type() == record_type)
            .cloned()
            .collect()
    }

    fn soa(&self) -> Vec<Record> {
        let soa = SOA::new(name("ns.invalid."), name("hostmaster.invalid."), 1, 3600, 600, 86400, 60);
        vec![Record::from_rdata(self.origin.clone(), TTL, RData::SOA(soa))]
    }

    /// The reply of an authoritative-only server, which is what the root,
    /// TLD and hosting servers are.
    fn reply(&self, qname: &Name, qtype: RecordType) -> Reply {
        let answer = |answers: Vec<Record>, additional: Vec<Record>| Reply {
            rcode: ResponseCode::NoError,
            authoritative: true,
            answers,
            authority: Vec::new(),
            additional,
        };

        let exact = self.find(qname, qtype);
        if !exact.is_empty() {
            // like real servers, add the addresses of the servers named.
            let additional = exact
                .iter()
                .filter_map(|r| match r.data() {
                    RData::NS(ns) if !self.bare => Some(
                        [self.find(&ns.0, RecordType::AAAA), self.find(&ns.0, RecordType::A)].concat(),
                    ),
                    _ => None,
                })
                .flatten()
                .collect();
            return answer(exact, additional);
        }

        let alias = self.find(qname, RecordType::CNAME);
        if let Some(RData::CNAME(target)) = alias.first().map(Record::data) {
            let mut answers = alias.clone();
            answers.extend(self.find(&target.0, qtype));
            return answer(answers, Vec::new());
        }

        let delegation = self
            .delegations
            .iter()
            .filter(|(zone, _, _)| zone.zone_of(qname))
            .max_by_key(|(zone, _, _)| zone.num_labels());
        if let Some((_, ns, glue)) = delegation {
            return Reply {
                rcode: ResponseCode::NoError,
                authoritative: false,
                answers: Vec::new(),
                authority: ns.clone(),
                additional: glue.clone(),
            };
        }

        // the name exists (it or a name below it has records) but has no
        // record of this type, or it does not exist.
        let exists = self.records.iter().any(|r| qname.zone_of(r.name()));
        Reply {
            rcode: if exists { ResponseCode::NoError } else { ResponseCode::NXDomain },
            authoritative: true,
            answers: Vec::new(),
            authority: self.soa(),
            additional: Vec::new(),
        }
    }

    fn respond(&self, request: &Message) -> Option<Message> {
        let mut response = Message::new();
        response.set_id(request.id());
        response.set_message_type(MessageType::Response);
        response.set_op_code(request.op_code());
        response.add_queries(request.queries().to_vec());
        match self.fault {
            Some(Fault::Silent) => return None,
            Some(Fault::Refused) => {
                response.set_response_code(ResponseCode::Refused);
                return Some(response);
            }
            None => {}
        }
        let query = request.queries().first()?;
        let reply = self.reply(query.name(), query.query_type());
        response.set_response_code(reply.rcode);
        response.set_authoritative(reply.authoritative);
        response.add_answers(reply.answers);
        response.add_name_servers(reply.authority);
        response.add_additionals(reply.additional);
        Some(response)
    }
}

/// How many queries a server has received.
#[derive(Clone)]
struct Hits(Arc<AtomicUsize>);

impl Hits {
    fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

/// The servers of one test.
struct World {
    roots: Vec<(String, SocketAddr)>,
    routes: HashMap<IpAddr, SocketAddr>,
}

impl World {
    fn new() -> Self {
        Self { roots: Vec::new(), routes: HashMap::new() }
    }

    /// Starts a server for `zone` that the check reaches at `ip`. It runs
    /// until the test's runtime is dropped.
    async fn serve(&mut self, ip: &str, zone: Zone) -> Hits {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        self.routes.insert(ip.parse().unwrap(), socket.local_addr().unwrap());
        let hits = Hits(Arc::new(AtomicUsize::new(0)));
        let counter = hits.clone();
        tokio::spawn(async move {
            let mut buffer = [0u8; 1500];
            loop {
                let Ok((length, peer)) = socket.recv_from(&mut buffer).await else { continue };
                let Ok(request) = Message::from_vec(&buffer[..length]) else { continue };
                counter.0.fetch_add(1, Ordering::SeqCst);
                if let Some(response) = zone.respond(&request) {
                    let _ = socket.send_to(&response.to_vec().unwrap(), peer).await;
                }
            }
        });
        hits
    }

    /// Like [`serve`](Self::serve), for a root server: the walk starts at these.
    async fn root(&mut self, label: &str, ip: &str, zone: Zone) -> Hits {
        self.roots.push((label.to_string(), SocketAddr::new(ip.parse().unwrap(), 53)));
        self.serve(ip, zone).await
    }

    fn network(&self) -> Network {
        Network {
            roots: self.roots.clone(),
            routes: Some(self.routes.clone()),
            timeout: TIMEOUT,
            // servers are then tried in the order the zone data lists them.
            shuffle: false,
        }
    }

    async fn check(&self, name: &str, record_type: &str) -> Result<Report, Error> {
        check_on(&self.network(), name, record_type, &Options::default()).await
    }

    async fn check_parents(&self, name: &str, record_type: &str) -> Result<Report, Error> {
        let options = Options { parent_ns: true, ..Options::default() };
        check_on(&self.network(), name, record_type, &options).await
    }
}

// The usual setup: one root, two servers for `test.`, and `example.test.` on
// two servers of its own.
const ROOT: &str = "198.51.100.1";
const TLD_A: &str = "198.51.100.11";
const TLD_B: &str = "198.51.100.12";
const NS1: &str = "192.0.2.1";
const NS2: &str = "192.0.2.2";
const NS3: &str = "192.0.2.3";
const ROOT_NAME: &str = "a.root-servers.test";

fn root() -> Zone {
    Zone::new(".").delegate("test.", &[("a.nic.test.", TLD_A), ("b.nic.test.", TLD_B)])
}

fn tld() -> Zone {
    Zone::new("test.")
        .delegate("example.test.", &[("ns1.example.test.", NS1), ("ns2.example.test.", NS2)])
}

fn example() -> Zone {
    Zone::new("example.test.")
        .ns("example.test.", "ns1.example.test.")
        .ns("example.test.", "ns2.example.test.")
        .a("ns1.example.test.", NS1)
        .a("ns2.example.test.", NS2)
        .aaaa("ns1.example.test.", "2001:db8::1")
        .aaaa("ns2.example.test.", "2001:db8::2")
        .a("example.test.", "203.0.113.10")
        .a("example.test.", "203.0.113.11")
        .a("host.example.test.", "203.0.113.20")
        .cname("www.example.test.", "host.example.test.")
        .cname("apex.example.test.", "example.test.")
        .mx("example.test.", 10, "mail.example.test.")
        .txt("example.test.", "v=spf1 -all")
}

struct Servers {
    world: World,
    root: Hits,
    tld_a: Hits,
    tld_b: Hits,
    ns1: Hits,
    ns2: Hits,
}

async fn serve(root: Zone, tld_a: Zone, tld_b: Zone, ns1: Zone, ns2: Zone) -> Servers {
    let mut world = World::new();
    let root = world.root(ROOT_NAME, ROOT, root).await;
    let tld_a = world.serve(TLD_A, tld_a).await;
    let tld_b = world.serve(TLD_B, tld_b).await;
    let ns1 = world.serve(NS1, ns1).await;
    let ns2 = world.serve(NS2, ns2).await;
    Servers { world, root, tld_a, tld_b, ns1, ns2 }
}

async fn usual() -> Servers {
    serve(root(), tld(), tld(), example(), example()).await
}

fn via(report: &Report) -> Vec<&str> {
    report.hops.iter().map(|h| h.server.as_str()).collect()
}

fn answers(report: &Report) -> Vec<(&str, Option<Vec<&str>>)> {
    report.servers.iter().map(|s| (s.server.as_str(), s.data())).collect()
}

fn walk_error(result: Result<Report, Error>) -> String {
    match result {
        Err(Error::Walk(message)) => message,
        other => panic!("expected the walk to fail, got {other:?}"),
    }
}

#[tokio::test]
async fn walks_from_the_root_to_every_authoritative_server() {
    let s = usual().await;
    let report = s.world.check("example.test", "A").await.unwrap();

    assert_eq!((report.name.as_str(), report.record_type.as_str()), ("example.test", "A"));
    assert_eq!(via(&report), [ROOT_NAME, "a.nic.test.", "ns1.example.test."]);
    assert_eq!(report.hops[1].address, format!("{TLD_A}:53").parse().unwrap());
    assert!(!report.hops[0].authoritative && report.hops[2].authoritative);

    let both = Some(vec!["203.0.113.10", "203.0.113.11"]);
    assert_eq!(
        answers(&report),
        [("ns1.example.test.", both.clone()), ("ns2.example.test.", both)]
    );
    let first = report.servers[0].response.as_ref().unwrap();
    assert_eq!(first.address, format!("{NS1}:53").parse().unwrap());
    assert_eq!((first.rcode.as_str(), first.authoritative), ("NoError", true));

    let d = &report.delegation;
    assert_eq!((d.parent_zone.as_str(), d.parent_server.as_str()), ("test.", "a.nic.test."));
    assert_eq!(d.parent_ns, ["ns1.example.test.", "ns2.example.test."]);
    assert_eq!(d.matches(), Some(true));
    assert_eq!(report.parent_check, None);
    assert_eq!(report.problems(None), Vec::<String>::new());
}

#[tokio::test]
async fn sends_only_the_queries_it_needs() {
    let s = usual().await;
    s.world.check("example.test", "A").await.unwrap();
    // the walk asks one server per level; then each authoritative server is
    // asked once for the record.
    assert_eq!(
        [s.root.count(), s.tld_a.count(), s.tld_b.count(), s.ns1.count(), s.ns2.count()],
        [1, 1, 0, 2, 1]
    );
}

#[tokio::test]
async fn returns_other_record_types() {
    let s = usual().await;
    let mx = s.world.check("example.test", "mx").await.unwrap();
    assert_eq!(mx.record_type, "MX");
    assert_eq!(mx.servers[0].data(), Some(vec!["10 mail.example.test."]));

    let txt = s.world.check("example.test", "TXT").await.unwrap();
    assert_eq!(txt.servers[1].data(), Some(vec!["v=spf1 -all"]));
    assert_eq!(txt.problems(Some("v=spf1 -all")), Vec::<String>::new());

    let ns = s.world.check("example.test", "NS").await.unwrap();
    assert_eq!(ns.servers[0].data(), Some(vec!["ns1.example.test.", "ns2.example.test."]));
}

#[tokio::test]
async fn a_name_inside_a_zone_is_asked_of_the_zones_servers() {
    let s = usual().await;
    let report = s.world.check("host.example.test", "A").await.unwrap();
    // not a zone of its own: no NS set at the name, so nothing to compare.
    assert_eq!(report.delegation.apex_ns, None);
    assert_eq!(report.delegation.matches(), None);
    let host = Some(vec!["203.0.113.20"]);
    assert_eq!(answers(&report), [("ns1.example.test.", host.clone()), ("ns2.example.test.", host)]);
    assert_eq!(report.problems(None), Vec::<String>::new());
}

#[tokio::test]
async fn an_alias_is_returned_with_its_target() {
    let s = usual().await;
    let report = s.world.check("www.example.test", "A").await.unwrap();
    assert_eq!(report.servers.len(), 2);
    for server in &report.servers {
        assert_eq!(server.data(), Some(vec!["host.example.test.", "203.0.113.20"]));
        let types: Vec<&str> =
            server.response.as_ref().unwrap().answers.iter().map(|r| r.record_type.as_str()).collect();
        assert_eq!(types, ["CNAME", "A"]);
    }
    assert_eq!(report.problems(None), Vec::<String>::new());
}

#[tokio::test]
async fn a_name_with_no_record_of_the_type_is_an_empty_answer() {
    let s = usual().await;
    let report = s.world.check("example.test", "AAAA").await.unwrap();
    assert_eq!(answers(&report), [("ns1.example.test.", Some(vec![])), ("ns2.example.test.", Some(vec![]))]);
    let response = report.servers[0].response.as_ref().unwrap();
    assert_eq!(response.rcode, "NoError");
    assert_eq!(response.authority[0].record_type, "SOA");
    assert_eq!(report.problems(None), Vec::<String>::new());
    assert_eq!(report.problems(Some("2001:db8::1")).len(), 2);
}

#[tokio::test]
async fn a_name_that_does_not_exist_fails_the_walk() {
    let s = usual().await;
    let in_zone = walk_error(s.world.check("missing.example.test", "A").await);
    assert!(in_zone.contains("ns1.example.test.") && in_zone.contains("NXDomain"), "{in_zone}");

    let no_tld = walk_error(s.world.check("example.nosuchtld", "A").await);
    assert!(no_tld.contains(ROOT_NAME) && no_tld.contains("NXDomain"), "{no_tld}");
    // neither name was asked of a server further down than the one that
    // said it does not exist.
    assert_eq!(s.ns2.count(), 0);
}

#[tokio::test]
async fn a_server_that_does_not_reply_is_skipped_in_the_walk() {
    let s = serve(root(), tld().faulty(Fault::Silent), tld(), example(), example()).await;
    let report = s.world.check("example.test", "A").await.unwrap();
    assert_eq!(via(&report), [ROOT_NAME, "b.nic.test.", "ns1.example.test."]);
    let skipped = &report.hops[1].skipped;
    assert_eq!(skipped.len(), 1);
    assert_eq!((skipped[0].server.as_str(), skipped[0].reason.as_str()), ("a.nic.test.", "timeout"));
    assert_eq!(report.problems(None), Vec::<String>::new());
}

#[tokio::test]
async fn an_authoritative_server_that_does_not_reply_is_reported() {
    let s = serve(root(), tld(), tld(), example(), example().faulty(Fault::Silent)).await;
    let report = s.world.check("example.test", "A").await.unwrap();
    assert_eq!(report.servers[0].data(), Some(vec!["203.0.113.10", "203.0.113.11"]));
    let dead = &report.servers[1];
    assert_eq!((dead.server.as_str(), dead.data()), ("ns2.example.test.", None));
    assert_eq!(dead.errors, [format!("{NS2}:53: timeout")]);
    assert_eq!(report.problems(None), ["ns2.example.test did not answer"]);
}

#[tokio::test]
async fn no_server_replying_fails_the_walk() {
    let s = serve(root().faulty(Fault::Silent), tld(), tld(), example(), example()).await;
    let message = walk_error(s.world.check("example.test", "A").await);
    assert!(message.contains("no usable response from any of 1 candidate(s)"), "{message}");
    assert!(message.contains(&format!("{ROOT_NAME} ({ROOT}:53): timeout")), "{message}");
    assert_eq!(s.tld_a.count() + s.tld_b.count(), 0);
}

#[tokio::test]
async fn servers_that_disagree_are_a_problem() {
    let stale = example().without("example.test.").a("example.test.", "203.0.113.99");
    let s = serve(root(), tld(), tld(), example(), stale).await;
    let report = s.world.check("example.test", "A").await.unwrap();
    assert_eq!(
        answers(&report),
        [
            ("ns1.example.test.", Some(vec!["203.0.113.10", "203.0.113.11"])),
            ("ns2.example.test.", Some(vec!["203.0.113.99"])),
        ]
    );
    assert_eq!(report.problems(None), ["authoritative servers return different answers"]);
    assert_eq!(
        report.problems(Some("203.0.113.10")),
        [
            "ns2.example.test does not return 203.0.113.10",
            "authoritative servers return different answers",
        ]
    );
}

#[tokio::test]
async fn an_expected_value_must_be_on_every_server() {
    let s = usual().await;
    let report = s.world.check("example.test", "A").await.unwrap();
    assert_eq!(report.problems(Some("203.0.113.11")), Vec::<String>::new());
    assert_eq!(
        report.problems(Some("203.0.113.12")),
        [
            "ns1.example.test does not return 203.0.113.12",
            "ns2.example.test does not return 203.0.113.12",
        ]
    );
    let mx = s.world.check("example.test", "MX").await.unwrap();
    assert_eq!(mx.problems(Some("10 MAIL.example.test")), Vec::<String>::new());
}

#[tokio::test]
async fn a_delegation_that_differs_from_the_zones_own_ns_set_is_a_problem() {
    // the zone has moved ns2 to ns3, the parent still lists ns2.
    let moved = example()
        .without("example.test.")
        .ns("example.test.", "ns1.example.test.")
        .ns("example.test.", "ns3.example.test.")
        .a("ns3.example.test.", NS3)
        .a("example.test.", "203.0.113.10");
    let mut s = serve(root(), tld(), tld(), moved.clone(), moved.clone()).await;
    let ns3 = s.world.serve(NS3, moved).await;
    let report = s.world.check("example.test", "A").await.unwrap();

    let d = &report.delegation;
    assert_eq!(d.parent_ns, ["ns1.example.test.", "ns2.example.test."]);
    assert_eq!(d.apex_ns.as_deref().unwrap(), ["ns1.example.test.", "ns3.example.test."]);
    assert_eq!(d.matches(), Some(false));
    // the zone's own set is the one that gets asked.
    let ten = Some(vec!["203.0.113.10"]);
    assert_eq!(answers(&report), [("ns1.example.test.", ten.clone()), ("ns3.example.test.", ten)]);
    assert_eq!(ns3.count(), 1);
    assert_eq!(report.problems(None), ["parent and apex NS sets differ"]);
}

#[tokio::test]
async fn the_parent_check_asks_every_parent_server() {
    let s = usual().await;
    let report = s.world.check_parents("example.test", "A").await.unwrap();
    let parents = report.parent_check.as_ref().unwrap();
    assert_eq!(parents.len(), 2);
    let servers: Vec<&str> = parents.iter().map(|p| p.server.as_str()).collect();
    assert_eq!(servers, ["a.nic.test.", "b.nic.test."]);
    for parent in parents {
        let answer = parent.result.as_ref().unwrap();
        assert_eq!(answer.ns, ["ns1.example.test.", "ns2.example.test."]);
        assert!(!answer.authoritative);
    }
    assert_eq!(crate::parent_ns_sets(parents).len(), 1);
    assert_eq!(report.problems(None), Vec::<String>::new());
    // the walk went through a.nic only; b.nic was asked by the parent check.
    assert_eq!((s.tld_a.count(), s.tld_b.count()), (2, 1));
}

#[tokio::test]
async fn parent_servers_that_disagree_are_a_problem() {
    // b.nic has not picked up the change of nameservers yet.
    let old = Zone::new("test.")
        .delegate("example.test.", &[("ns1.example.test.", NS1), ("old.example.test.", NS2)]);
    let s = serve(root(), tld(), old, example(), example()).await;
    let report = s.world.check_parents("example.test", "A").await.unwrap();
    let parents = report.parent_check.as_ref().unwrap();
    assert_eq!(parents[1].result.as_ref().unwrap().ns, ["ns1.example.test.", "old.example.test."]);
    assert_eq!(crate::parent_ns_sets(parents).len(), 2);
    assert_eq!(report.problems(None), ["parent-zone servers disagree on the NS set"]);
}

#[tokio::test]
async fn a_parent_server_that_does_not_reply_is_reported_not_a_problem() {
    let s = serve(root(), tld(), tld().faulty(Fault::Silent), example(), example()).await;
    let report = s.world.check_parents("example.test", "A").await.unwrap();
    let parents = report.parent_check.as_ref().unwrap();
    assert!(parents[0].result.is_ok());
    assert_eq!(parents[1].result, Err("timeout".to_string()));
    assert_eq!(report.problems(None), Vec::<String>::new());
}

#[tokio::test]
async fn a_referral_without_addresses_is_resolved_from_the_root() {
    // example.test is hosted on servers in another zone, so the referral
    // from test. names them without glue.
    const HOST1: &str = "192.0.2.101";
    const HOST2: &str = "192.0.2.102";
    let tld = Zone::new("test.")
        .delegate("example.test.", &[("ns1.dnshost.test.", ""), ("ns2.dnshost.test.", "")])
        .delegate("dnshost.test.", &[("ns1.dnshost.test.", HOST1), ("ns2.dnshost.test.", HOST2)]);
    // the hosting servers serve their own zone and their customer's.
    let hosting = Zone::new("dnshost.test.")
        .ns("dnshost.test.", "ns1.dnshost.test.")
        .ns("dnshost.test.", "ns2.dnshost.test.")
        .a("ns1.dnshost.test.", HOST1)
        .a("ns2.dnshost.test.", HOST2)
        .ns("example.test.", "ns1.dnshost.test.")
        .ns("example.test.", "ns2.dnshost.test.")
        .a("example.test.", "203.0.113.10");

    let mut world = World::new();
    world.root(ROOT_NAME, ROOT, root()).await;
    world.serve(TLD_A, tld.clone()).await;
    world.serve(TLD_B, tld).await;
    world.serve(HOST1, hosting.clone()).await;
    world.serve(HOST2, hosting).await;
    let report = world.check("example.test", "A").await.unwrap();

    assert_eq!(via(&report), [ROOT_NAME, "a.nic.test.", "ns1.dnshost.test."]);
    assert_eq!(report.hops[2].address, format!("{HOST1}:53").parse().unwrap());
    // the referral hop records the walk that found the server's address.
    let sub = &report.hops[1].sub_chains;
    assert_eq!(sub.len(), 1);
    assert_eq!(sub[0].name, "ns1.dnshost.test.");
    let found = sub[0].hops.last().unwrap();
    assert_eq!(found.answers[0].data, HOST1);

    let ten = Some(vec!["203.0.113.10"]);
    assert_eq!(answers(&report), [("ns1.dnshost.test.", ten.clone()), ("ns2.dnshost.test.", ten)]);
    assert_eq!(report.problems(None), Vec::<String>::new());
}

#[tokio::test]
async fn progress_is_traced() {
    let s = usual().await;
    let lines = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let sink = lines.clone();
    let options = Options {
        trace: Some(Arc::new(move |line: &str| sink.lock().unwrap().push(line.to_string()))),
        ..Options::default()
    };
    check_on(&s.world.network(), "example.test", "A", &options).await.unwrap();
    let lines = lines.lock().unwrap();
    assert!(lines.iter().any(|l| l.contains("hop 0 NS example.test:")), "{lines:?}");
    assert!(lines.iter().any(|l| l.contains(&format!("poll ns2.example.test. {NS2}:53 A"))), "{lines:?}");
}

#[tokio::test]
async fn a_server_without_a_route_is_never_queried() {
    // the delegation points at an address no test server has: the query
    // must fail here, not go out to that address.
    let tld = Zone::new("test.").delegate("example.test.", &[("ns1.example.test.", "203.0.113.200")]);
    let mut world = World::new();
    world.root(ROOT_NAME, ROOT, root()).await;
    world.serve(TLD_A, tld.clone()).await;
    world.serve(TLD_B, tld).await;
    let message = walk_error(world.check("example.test", "A").await);
    assert!(message.contains("no route to 203.0.113.200:53"), "{message}");
}

#[tokio::test]
async fn an_authoritative_server_that_refuses_is_a_problem() {
    let s = serve(root(), tld(), tld(), example(), example().faulty(Fault::Refused)).await;
    let report = s.world.check("example.test", "A").await.unwrap();
    let refusing = report.servers[1].response.as_ref().unwrap();
    assert_eq!((refusing.rcode.as_str(), refusing.answers.len()), ("Refused", 0));
    assert_eq!(report.problems(None), ["authoritative servers return different answers"]);
}

#[tokio::test]
async fn ipv6_addresses_in_a_referral_are_not_queried() {
    let s = usual().await;
    let report = s.world.check_parents("example.test", "A").await.unwrap();
    // both referrals carried an IPv6 address for every server...
    for hop in &report.hops[..2] {
        let types: Vec<&str> = hop.additional.iter().map(|r| r.record_type.as_str()).collect();
        assert_eq!(types, ["AAAA", "A", "AAAA", "A"]);
    }
    // ...and nothing was sent to one: it would show as a server skipped in
    // the walk, an error on an authoritative server, or a parent server
    // with an IPv6 address.
    assert!(report.hops.iter().all(|h| h.skipped.is_empty() && h.address.is_ipv4()));
    assert!(report.servers.iter().all(|s| s.errors.is_empty()));
    let parents = report.parent_check.as_ref().unwrap();
    assert!(parents.len() == 2 && parents.iter().all(|p| p.address.is_ipv4()));
    assert_eq!(report.problems(None), Vec::<String>::new());
}

#[tokio::test]
async fn servers_are_found_from_the_parents_glue_when_the_zone_gives_no_addresses() {
    let s = serve(root(), tld(), tld(), example().bare(), example().bare()).await;
    let report = s.world.check("example.test", "A").await.unwrap();
    assert!(report.hops[2].additional.is_empty());
    let both = Some(vec!["203.0.113.10", "203.0.113.11"]);
    assert_eq!(answers(&report), [("ns1.example.test.", both.clone()), ("ns2.example.test.", both)]);
    assert_eq!(report.servers[1].response.as_ref().unwrap().address, format!("{NS2}:53").parse().unwrap());
    assert_eq!(report.problems(None), Vec::<String>::new());
}

#[tokio::test]
async fn a_server_only_the_zone_lists_is_resolved_when_the_zone_gives_no_addresses() {
    // the zone lists ns3, which the parent has no glue for, and answers
    // without addresses: ns3's address has to be looked up by a walk.
    let moved = example()
        .ns("example.test.", "ns3.example.test.")
        .a("ns3.example.test.", NS3)
        .bare();
    let mut s = serve(root(), tld(), tld(), moved.clone(), moved.clone()).await;
    let ns3 = s.world.serve(NS3, moved).await;
    let report = s.world.check("example.test", "A").await.unwrap();
    assert_eq!(report.servers.len(), 3);
    let third = &report.servers[2];
    assert_eq!(third.server, "ns3.example.test.");
    assert_eq!(third.response.as_ref().unwrap().address, format!("{NS3}:53").parse().unwrap());
    assert_eq!(ns3.count(), 1);
    assert_eq!(report.problems(None), ["parent and apex NS sets differ"]);
}

/// What a response looks like, leaving out everything that differs from
/// one zone to the next: the code, the authoritative flag, and which record
/// types each section holds.
fn shape(rcode: &str, authoritative: bool, sections: [&[crate::Record]; 3]) -> String {
    let types = |records: &[crate::Record]| {
        let set: std::collections::BTreeSet<&str> =
            records.iter().map(|r| r.record_type.as_str()).collect();
        set.into_iter().collect::<Vec<_>>().join(",")
    };
    format!(
        "{rcode} {} answer=[{}] authority=[{}] additional=[{}]",
        if authoritative { "authoritative" } else { "not-authoritative" },
        types(sections[0]),
        types(sections[1]),
        types(sections[2]),
    )
}

#[derive(Clone, Copy)]
enum Pick {
    /// A hop of the walk, counted from the root.
    Hop(usize),
    LastHop,
    /// The first authoritative server's answer to the question itself.
    Answer,
    /// The walk fails: what it says about the server that ended it.
    Failure,
}

type Case = (&'static str, &'static str, &'static str, Pick);
type Shapes = std::collections::BTreeMap<&'static str, std::collections::BTreeSet<String>>;

async fn shapes(
    cases: &[Case],
    run: impl AsyncFn(&'static str, &'static str) -> Result<Report, Error>,
) -> Shapes {
    let mut results = HashMap::new();
    let mut out = Shapes::new();
    for &(situation, name, record_type, pick) in cases {
        if let std::collections::hash_map::Entry::Vacant(slot) = results.entry((name, record_type)) {
            slot.insert(run(name, record_type).await);
        }
        let hop = |h: &crate::Hop| {
            shape(&h.rcode, h.authoritative, [&h.answers, &h.authority, &h.additional])
        };
        let found = match (&results[&(name, record_type)], pick) {
            (Ok(report), Pick::Hop(n)) => hop(&report.hops[n]),
            (Ok(report), Pick::LastHop) => hop(report.hops.last().unwrap()),
            (Ok(report), Pick::Answer) => {
                let server = &report.servers[0];
                let r = server.response.as_ref().unwrap_or_else(|| panic!("{name}: {server:?}"));
                shape(&r.rcode, r.authoritative, [&r.answers, &r.authority, &[]])
            }
            (Err(Error::Walk(message)), Pick::Failure) => {
                message[message.find(" returned").unwrap_or(0)..].trim().to_string()
            }
            (other, _) => panic!("{situation} ({name} {record_type}): unexpected {other:?}"),
        };
        out.entry(situation).or_default().insert(found);
    }
    out
}

/// Compares what the mock servers send with what real servers send in the
/// same situations, so that the mocks cannot quietly drift from reality.
/// It sends about 40 queries; CI runs it weekly and for pushes to main
/// (`cargo test -p dnschk-core -- --ignored`).
///
/// Real servers do not all behave alike, so a situation can have several
/// shapes. If this fails because a real server now answers differently,
/// change the mock to match (or add the new behaviour as a variant, as
/// [`Zone::bare`] is) and add a test of how the check copes with it.
#[tokio::test]
#[ignore = "queries public DNS servers"]
async fn mock_servers_answer_like_real_ones() {
    use Pick::*;
    let real: &[Case] = &[
        ("root referral", "example.com", "A", Hop(0)),
        ("TLD referral", "example.com", "A", Hop(1)),
        // Cloudflare answers with the NS records alone, ISC's own BIND
        // servers add the servers' addresses.
        ("zone's NS answer", "example.com", "A", LastHop),
        ("zone's NS answer", "isc.org", "A", LastHop),
        ("answer", "example.com", "A", Answer),
        ("name inside a zone", "www.example.com", "A", LastHop),
        // an alias for the zone's own name, and one for a name elsewhere.
        ("alias", "www.github.com", "A", LastHop),
        ("alias", "www.wikipedia.org", "A", LastHop),
        ("no record of the type", "example.com", "SRV", Answer),
        ("missing name", "nosuchname-dnschk.example.com", "A", Failure),
        ("missing TLD", "dnschk-test.invalid", "A", Failure),
    ];
    let mock: &[Case] = &[
        ("root referral", "example.test", "A", Hop(0)),
        ("TLD referral", "example.test", "A", Hop(1)),
        ("zone's NS answer", "example.test", "A", LastHop),
        ("answer", "example.test", "A", Answer),
        ("name inside a zone", "host.example.test", "A", LastHop),
        ("alias", "apex.example.test", "A", LastHop),
        ("alias", "www.example.test", "A", LastHop),
        ("no record of the type", "example.test", "SRV", Answer),
        ("missing name", "missing.example.test", "A", Failure),
        ("missing TLD", "example.nosuchtld", "A", Failure),
    ];
    let bare_mock: &[Case] = &[("zone's NS answer", "example.test", "A", LastHop)];

    let usual = usual().await;
    let bare = serve(root(), tld(), tld(), example().bare(), example().bare()).await;
    let mut mocked = shapes(mock, async |n, t| usual.world.check(n, t).await).await;
    for (situation, found) in shapes(bare_mock, async |n, t| bare.world.check(n, t).await).await {
        mocked.entry(situation).or_default().extend(found);
    }
    let real = shapes(real, async |n, t| crate::check(n, t, &Options::default()).await).await;

    assert_eq!(mocked, real, "left: the mock servers, right: the real ones");
}
