//! The default text report: which servers were asked and what they answered.
//! `-v` prints the full report from `main.rs` instead.

use std::collections::HashSet;
use std::fmt::Write;

use hickory_client::proto::op::ResponseCode;
use hickory_client::proto::rr::{Name, RecordType};

use crate::{AuthPoll, ChainResult, ParentPoll, distinct_ns_sets, extract_ns_names};

pub fn report(
    name: &Name,
    qtype: RecordType,
    chain: &ChainResult,
    parent_polls: Option<&[ParentPoll]>,
    auth_polls: &[AuthPoll],
) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "{} {qtype}", host(name));
    let hops: Vec<&str> = chain.steps.iter().map(|s| trim(&s.server_label)).collect();
    if !hops.is_empty() {
        let _ = writeln!(o, "via {}", hops.join(" -> "));
    }
    if let Some(note) = delegation_note(chain) {
        let _ = writeln!(o, "{note}");
    }
    if let Some(polls) = parent_polls {
        parent_check(&mut o, name, polls);
    }
    o.push('\n');
    for p in auth_polls {
        auth(&mut o, qtype, p);
    }
    o.push('\n');
    let _ = writeln!(o, "{}", summary(auth_polls));
    o
}

fn trim(s: &str) -> &str {
    s.strip_suffix('.').unwrap_or(s)
}

pub(crate) fn host(n: &Name) -> String {
    trim(&n.to_string()).to_string()
}

fn hosts(names: &[String]) -> String {
    names.iter().map(|n| trim(n)).collect::<Vec<_>>().join(", ")
}

fn sorted(names: &[Name]) -> Vec<String> {
    let mut v: Vec<String> = names.iter().map(Name::to_string).collect();
    v.sort();
    v.dedup();
    v
}

/// The parent's and the apex's NS sets, if the two differ. `None` for a name
/// that is not a zone apex, where there is no apex set to compare.
pub(crate) fn delegation_difference(chain: &ChainResult) -> Option<(Vec<String>, Vec<String>)> {
    if chain.apex_answer.is_empty() {
        return None;
    }
    let parent = sorted(&chain.parent_ns);
    let apex = sorted(&extract_ns_names(&chain.apex_answer));
    (parent != apex).then_some((parent, apex))
}

fn delegation_note(chain: &ChainResult) -> Option<String> {
    let (parent, apex) = delegation_difference(chain)?;
    Some(format!(
        "note: parent and apex NS sets differ (parent: {}; apex: {})",
        hosts(&parent),
        hosts(&apex)
    ))
}

fn parent_check(o: &mut String, name: &Name, polls: &[ParentPoll]) {
    let zone = host(&name.base_name());
    let answered = polls.iter().filter(|p| p.result.is_ok()).count();
    let failed = polls.len() - answered;
    let distinct = distinct_ns_sets(polls);
    match distinct.len() {
        0 => {
            let _ = writeln!(o, "parent NS: no {zone} server returned an NS set");
        }
        1 => {
            let ns = distinct.iter().next().map(|s| hosts(s)).unwrap_or_default();
            let _ = writeln!(o, "parent NS: all {answered} {zone} servers agree ({ns})");
        }
        _ => {
            let _ = writeln!(o, "parent NS: {zone} servers DISAGREE");
            for p in polls {
                if let Ok(r) = &p.result {
                    let _ = writeln!(o, "  {}: {}", trim(&p.label), hosts(&r.ns));
                }
            }
        }
    }
    if failed > 0 {
        let _ = writeln!(o, "  ({failed} {zone} server(s) did not respond)");
    }
}

/// The record data one server returned, in the order it returned it.
fn answers(qtype: RecordType, p: &AuthPoll) -> Option<Vec<String>> {
    let (_, resp) = p.response.as_ref()?;
    Some(
        resp.answers
            .iter()
            .map(|r| {
                // a CNAME in front of the answer, say: name the type.
                if r.record_type() == qtype {
                    r.data().to_string()
                } else {
                    format!("{} {}", r.record_type(), r.data())
                }
            })
            .collect(),
    )
}

fn auth(o: &mut String, qtype: RecordType, p: &AuthPoll) {
    let _ = writeln!(o, "{}", host(&p.ns));
    let Some((_, resp)) = &p.response else {
        let _ = writeln!(o, "  failed: {}", p.errors.join("; "));
        return;
    };
    let data = answers(qtype, p).unwrap_or_default();
    if data.is_empty() {
        if resp.rcode == ResponseCode::NoError {
            let _ = writeln!(o, "  (no answer)");
        } else {
            let _ = writeln!(o, "  (no answer, {:?})", resp.rcode);
        }
    }
    for d in data {
        let _ = writeln!(o, "  {d}");
    }
}

fn summary(polls: &[AuthPoll]) -> String {
    let sets: HashSet<Vec<String>> = polls
        .iter()
        .filter_map(|p| answers(RecordType::ANY, p))
        .map(|mut v| {
            v.sort();
            v
        })
        .collect();
    let answered = polls.iter().filter(|p| p.response.is_some()).count();
    let mut s = format!("{answered} of {} servers answered", polls.len());
    if answered > 1 {
        s.push_str(if sets.len() == 1 { ", all agree" } else { ", answers DIFFER" });
    }
    s
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{DnsResp, ParentNs, Step};
    use hickory_client::proto::rr::rdata::{A, NS};
    use hickory_client::proto::rr::{RData, Record};
    use std::str::FromStr;

    pub(crate) fn name(s: &str) -> Name {
        Name::from_str(s).unwrap()
    }

    fn step(label: &str) -> Step {
        Step {
            server_label: label.into(),
            server_addr: "192.0.2.1:53".parse().unwrap(),
            qname: name("example.com."),
            qtype: RecordType::NS,
            rcode: ResponseCode::NoError,
            aa: false,
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            skipped: Vec::new(),
            sub: Vec::new(),
        }
    }

    pub(crate) fn chain(parent: &[&str], apex: &[&str]) -> ChainResult {
        ChainResult {
            steps: vec![step("a.root-servers.net"), step("ns1.test.")],
            parent_ns: parent.iter().map(|s| name(s)).collect(),
            parent_glue: Vec::new(),
            apex_answer: apex
                .iter()
                .map(|s| Record::from_rdata(name("example.com."), 300, RData::NS(NS(name(s)))))
                .collect(),
            auth_label: "auth".into(),
            parent_label: "parent".into(),
            parent_servers: Vec::new(),
        }
    }

    pub(crate) fn answered(ns: &str, last_octet: u8) -> AuthPoll {
        let a = Record::from_rdata(name("example.com."), 60, RData::A(A::new(192, 0, 2, last_octet)));
        AuthPoll {
            ns: name(ns),
            response: Some((
                "192.0.2.1:53".parse().unwrap(),
                DnsResp {
                    rcode: ResponseCode::NoError,
                    aa: true,
                    answers: vec![a],
                    authority: Vec::new(),
                    additional: Vec::new(),
                },
            )),
            errors: Vec::new(),
        }
    }

    pub(crate) fn parent(label: &str, ns: Result<&[&str], &str>) -> ParentPoll {
        ParentPoll {
            label: label.into(),
            addr: "192.0.2.1:53".parse().unwrap(),
            result: ns.map_err(String::from).map(|ns| ParentNs {
                rcode: ResponseCode::NoError,
                aa: false,
                ns: ns.iter().map(|s| s.to_string()).collect(),
            }),
        }
    }

    #[test]
    fn report_lists_hostnames_and_answers() {
        let c = chain(&["ns1.test.", "ns2.test."], &["ns2.test.", "ns1.test."]);
        let polls = [answered("ns1.test.", 7), answered("ns2.test.", 7)];
        assert_eq!(
            report(&name("example.com"), RecordType::A, &c, None, &polls),
            "example.com A\n\
             via a.root-servers.net -> ns1.test\n\
             \n\
             ns1.test\n  192.0.2.7\n\
             ns2.test\n  192.0.2.7\n\
             \n\
             2 of 2 servers answered, all agree\n"
        );
    }

    #[test]
    fn report_flags_differences_and_failures() {
        let c = chain(&["ns1.test."], &["ns2.test."]);
        let failed = AuthPoll {
            ns: name("ns3.test."),
            response: None,
            errors: vec!["192.0.2.3:53: timeout".into()],
        };
        let polls = [answered("ns1.test.", 7), answered("ns2.test.", 8), failed];
        let r = report(&name("example.com"), RecordType::A, &c, None, &polls);
        assert!(r.contains("note: parent and apex NS sets differ (parent: ns1.test; apex: ns2.test)"));
        assert!(r.contains("ns3.test\n  failed: 192.0.2.3:53: timeout\n"));
        assert!(r.ends_with("2 of 3 servers answered, answers DIFFER\n"));
    }

    #[test]
    fn parent_check_is_one_line_when_servers_agree() {
        let mut o = String::new();
        let agree = [
            parent("a.gtld.", Ok(&["ns1.test.", "ns2.test."])),
            parent("b.gtld.", Ok(&["ns1.test.", "ns2.test."])),
            parent("c.gtld.", Err("timeout")),
        ];
        parent_check(&mut o, &name("example.com."), &agree);
        assert_eq!(
            o,
            "parent NS: all 2 com servers agree (ns1.test, ns2.test)\n  (1 com server(s) did not respond)\n"
        );

        let mut o = String::new();
        let differ = [parent("a.gtld.", Ok(&["ns1.test."])), parent("b.gtld.", Ok(&["ns2.test."]))];
        parent_check(&mut o, &name("example.com."), &differ);
        assert_eq!(o, "parent NS: com servers DISAGREE\n  a.gtld: ns1.test\n  b.gtld: ns2.test\n");
    }
}
