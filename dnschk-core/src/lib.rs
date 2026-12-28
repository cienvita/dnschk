//! Check a DNS record on every authoritative server.
//!
//! [`check`] walks the delegation chain from a root server to the
//! authoritative servers of a name, then asks each authoritative server for
//! the record. Every query goes straight to a root, TLD or authoritative
//! server, so no resolver cache is read or filled. That makes it suitable for
//! verifying a record right after changing it.
//!
//! This is the library behind the `dnschk` command. It is not a resolver:
//! every call starts again at a root server, so do not use it for regular
//! lookups.
//!
//! ```no_run
//! # async fn demo() -> Result<(), dnschk_core::Error> {
//! use dnschk_core::{Options, check};
//!
//! let report = check("example.com", "A", &Options::default()).await?;
//! for server in &report.servers {
//!     println!("{}: {:?}", server.server, server.data());
//! }
//! // empty when every server answered with the same records, 192.0.2.7 among them
//! let problems = report.problems(Some("192.0.2.7"));
//! # Ok(())
//! # }
//! ```
//!
//! `check` needs a Tokio runtime. Queries are sent over UDP and IPv4 only,
//! and a truncated answer is not retried over TCP.
//!
//! The API is at 0.1 and will change.

#[cfg(test)]
mod mock;
mod net;
mod verdict;
mod walk;

use std::collections::BTreeSet;
use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;

use hickory_client::proto::rr::{Name, RecordType};

/// Receives one line of progress per server attempt. See [`Options::trace`].
pub type Trace = Arc<dyn Fn(&str) + Send + Sync>;

/// What [`check`] should do beyond the basic walk and poll.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct Options {
    /// Also ask every server of the parent zone (all `.com` servers, say)
    /// for the NS delegation. The result is in [`Report::parent_check`].
    pub parent_ns: bool,
    /// Called with a line of text for each server attempt, as it happens.
    pub trace: Option<Trace>,
}

/// Why [`check`] returned no report.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The name is not a valid domain name.
    InvalidName { name: String, reason: String },
    /// The record type is not known.
    UnknownRecordType(String),
    /// The walk from the root did not reach an authoritative server, for
    /// example because the domain does not exist. Worth retrying if a
    /// delegation is being set up.
    Walk(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidName { name, reason } => write!(f, "invalid domain '{name}': {reason}"),
            Error::UnknownRecordType(t) => write!(f, "unknown record type '{t}'"),
            Error::Walk(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for Error {}

/// One resource record, as text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    pub ttl: u32,
    /// `A`, `MX`, ...
    pub record_type: String,
    /// The record data in presentation format, e.g. `192.0.2.7` or
    /// `10 mail.example.com.`.
    pub data: String,
}

impl fmt::Display for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} IN {} {}", self.name, self.ttl, self.record_type, self.data)
    }
}

/// One query of the walk from a root server, and the response to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hop {
    pub server: String,
    pub address: SocketAddr,
    /// The name and type asked for.
    pub name: String,
    pub record_type: String,
    /// The response code, e.g. `NoError` or `NXDomain`.
    pub rcode: String,
    pub authoritative: bool,
    pub answers: Vec<Record>,
    /// For a referral, the NS records of the zone referred to.
    pub authority: Vec<Record>,
    /// For a referral, the glue records.
    pub additional: Vec<Record>,
    /// Servers tried at this hop before one answered.
    pub skipped: Vec<Skipped>,
    /// Walks made to find the address of a nameserver that had no glue.
    pub sub_chains: Vec<SubChain>,
}

/// A server that was tried and passed over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub server: String,
    pub address: SocketAddr,
    pub reason: String,
}

/// A walk from the root for the address of the nameserver `name`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubChain {
    pub name: String,
    pub hops: Vec<Hop>,
}

/// The NS set the parent zone delegates to, and the NS set the zone itself
/// publishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delegation {
    /// The zone above the name, e.g. `com.` for `example.com`.
    pub parent_zone: String,
    /// The parent-zone server that gave the referral.
    pub parent_server: String,
    /// Sorted.
    pub parent_ns: Vec<String>,
    /// The server asked for the zone's own NS set.
    pub apex_server: String,
    /// Sorted. `None` if the name is not a zone apex (it has no NS records
    /// of its own); the parent's set is then used as the authoritative one.
    pub apex_ns: Option<Vec<String>>,
}

impl Delegation {
    /// Whether the parent and apex NS sets are the same. `None` if the name
    /// is not a zone apex.
    pub fn matches(&self) -> Option<bool> {
        self.apex_ns.as_ref().map(|apex| *apex == self.parent_ns)
    }
}

/// What one parent-zone server said about the delegation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentServer {
    pub server: String,
    pub address: SocketAddr,
    /// `Err` holds the reason the server gave no response.
    pub result: Result<ParentAnswer, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentAnswer {
    pub rcode: String,
    pub authoritative: bool,
    /// Sorted, without duplicates.
    pub ns: Vec<String>,
}

/// The distinct NS sets among the parent-zone servers that responded: one
/// set means they agree, none means no server responded.
pub fn parent_ns_sets(servers: &[ParentServer]) -> BTreeSet<&[String]> {
    servers
        .iter()
        .filter_map(|p| p.result.as_ref().ok().map(|r| r.ns.as_slice()))
        .collect()
}

/// The outcome of asking one authoritative server for the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerAnswer {
    /// The nameserver's host name.
    pub server: String,
    /// `None` if none of its addresses answered; see `errors`.
    pub response: Option<Response>,
    /// One entry per address that failed.
    pub errors: Vec<String>,
}

impl ServerAnswer {
    /// The data of the records the server returned, in its order. `None` if
    /// it did not answer, empty if it answered with no records.
    pub fn data(&self) -> Option<Vec<&str>> {
        let response = self.response.as_ref()?;
        Some(response.answers.iter().map(|r| r.data.as_str()).collect())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// The address that answered.
    pub address: SocketAddr,
    pub rcode: String,
    pub authoritative: bool,
    pub answers: Vec<Record>,
    /// Holds the zone's SOA record when there is no answer.
    pub authority: Vec<Record>,
}

/// Everything one [`check`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The name asked for.
    pub name: String,
    /// The record type asked for, in upper case.
    pub record_type: String,
    /// The walk from a root server to an authoritative server.
    pub hops: Vec<Hop>,
    pub delegation: Delegation,
    /// `None` unless [`Options::parent_ns`] was set.
    pub parent_check: Option<Vec<ParentServer>>,
    /// Every authoritative server, sorted by name.
    pub servers: Vec<ServerAnswer>,
}

impl Report {
    /// The reasons this result is not consistent; empty if it is.
    ///
    /// The checks: every authoritative server answered; all returned the
    /// same records; the parent and apex NS sets are equal; the parent-zone
    /// servers that responded agree (if they were asked). With `expect`,
    /// every server must also return that value. Host names in it match
    /// without case and without the trailing dot; TXT data must be exact.
    ///
    /// Servers that all still serve an old value agree with each other, so
    /// pass `expect` to check that a change has arrived.
    pub fn problems(&self, expect: Option<&str>) -> Vec<String> {
        verdict::problems(self, expect)
    }
}

/// Walks the delegation chain for `name` from a root server, then asks every
/// authoritative server for its `record_type` records (`"A"`, `"MX"`, ...,
/// in any case).
///
/// A server that does not answer is reported in [`Report::servers`], not as
/// an error. Must be called from within a Tokio runtime.
pub async fn check(name: &str, record_type: &str, options: &Options) -> Result<Report, Error> {
    check_on(&walk::Network::internet(), name, record_type, options).await
}

/// [`check`] against the given root servers; the tests pass ones of their own.
pub(crate) async fn check_on(
    net: &walk::Network,
    name: &str,
    record_type: &str,
    options: &Options,
) -> Result<Report, Error> {
    let qname = Name::from_str(name).map_err(|e| Error::InvalidName {
        name: name.to_string(),
        reason: e.to_string(),
    })?;
    let qtype = RecordType::from_str(&record_type.to_ascii_uppercase())
        .map_err(|_| Error::UnknownRecordType(record_type.to_string()))?;
    let trace = options.trace.as_deref();
    let mut rng = net.rng();

    let chain = walk::chain_walk(qname.clone(), RecordType::NS, &mut rng, 0, net, trace)
        .await
        .map_err(Error::Walk)?;

    let apex_ns = walk::extract_ns_names(&chain.apex_answer);
    // not a zone apex: the parent's delegation is the authoritative set.
    let auth_ns = if apex_ns.is_empty() { &chain.parent_ns } else { &apex_ns };

    let parent_check = if options.parent_ns {
        Some(walk::poll_parents(&qname, &chain.parent_servers, net, trace).await)
    } else {
        None
    };
    let servers = walk::poll_auths(&qname, qtype, &chain, auth_ns, &mut rng, net, trace).await;

    Ok(Report {
        name: qname.to_string(),
        record_type: qtype.to_string(),
        hops: chain.steps.iter().map(walk::hop).collect(),
        delegation: Delegation {
            parent_zone: qname.base_name().to_string(),
            parent_server: chain.parent_label,
            parent_ns: sorted(&chain.parent_ns),
            apex_server: chain.auth_label,
            apex_ns: (!apex_ns.is_empty()).then(|| sorted(&apex_ns)),
        },
        parent_check,
        servers,
    })
}

fn sorted(names: &[Name]) -> Vec<String> {
    let mut v: Vec<String> = names.iter().map(Name::to_string).collect();
    v.sort();
    v.dedup();
    v
}

fn record(r: &hickory_client::proto::rr::Record) -> Record {
    Record {
        name: r.name().to_string(),
        ttl: r.ttl(),
        record_type: r.record_type().to_string(),
        data: r.data().to_string(),
    }
}

fn records(rs: &[hickory_client::proto::rr::Record]) -> Vec<Record> {
    rs.iter().map(record).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // both fail before any query is sent, so these need no network.
    #[tokio::test]
    async fn rejects_bad_input_without_querying() {
        let options = Options::default();
        assert!(matches!(
            check("bad..name", "A", &options).await,
            Err(Error::InvalidName { .. })
        ));
        let e = check("example.com", "nope", &options).await.unwrap_err();
        assert_eq!(e, Error::UnknownRecordType("nope".into()));
        assert_eq!(e.to_string(), "unknown record type 'nope'");
    }

    #[test]
    fn check_can_be_spawned() {
        fn assert_send<T: Send>(_: T) {}
        let options = Options::default();
        assert_send(check("example.com", "A", &options));
    }

    #[test]
    fn delegation_match() {
        let mut d = Delegation {
            parent_zone: "com.".into(),
            parent_server: "p".into(),
            parent_ns: vec!["a.test.".into(), "b.test.".into()],
            apex_server: "a".into(),
            apex_ns: Some(vec!["a.test.".into(), "b.test.".into()]),
        };
        assert_eq!(d.matches(), Some(true));
        d.apex_ns = Some(vec!["a.test.".into()]);
        assert_eq!(d.matches(), Some(false));
        d.apex_ns = None;
        assert_eq!(d.matches(), None);
    }
}
