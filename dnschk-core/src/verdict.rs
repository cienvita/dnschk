//! The reasons a result does not count as consistent. An empty list means
//! every check passed.

use std::collections::HashSet;

use crate::{Report, parent_ns_sets};

pub(crate) fn problems(report: &Report, expect: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();

    if report.delegation.matches() == Some(false) {
        out.push("parent and apex NS sets differ".into());
    }
    if let Some(polls) = &report.parent_check {
        match parent_ns_sets(polls).len() {
            0 => out.push("no parent-zone server returned an NS set".into()),
            1 => {}
            _ => out.push("parent-zone servers disagree on the NS set".into()),
        }
    }

    if report.servers.is_empty() {
        out.push("no authoritative server to query".into());
    }
    let exact = report.record_type == "TXT";
    let mut sets: HashSet<Vec<&str>> = HashSet::new();
    for server in &report.servers {
        let name = server.server.trim_end_matches('.');
        let Some(mut data) = server.data() else {
            out.push(format!("{name} did not answer"));
            continue;
        };
        if let Some(want) = expect {
            if !data.iter().any(|d| matches(exact, d, want)) {
                out.push(format!("{name} does not return {want}"));
            }
        }
        data.sort();
        sets.insert(data);
    }
    if sets.len() > 1 {
        out.push("authoritative servers return different answers".into());
    }
    out
}

/// Whether record data `have` is the value asked for. Host names compare
/// without case and without the trailing dot; with `exact` (TXT data) the
/// two must be identical.
fn matches(exact: bool, have: &str, want: &str) -> bool {
    if exact {
        return have == want;
    }
    let norm = |s: &str| s.trim().trim_end_matches('.').to_ascii_lowercase();
    norm(have) == norm(want)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Delegation, ParentAnswer, ParentServer, Record, Response, ServerAnswer};

    fn names(ns: &[&str]) -> Vec<String> {
        ns.iter().map(|s| s.to_string()).collect()
    }

    fn report(parent: &[&str], apex: &[&str], servers: Vec<ServerAnswer>) -> Report {
        Report {
            name: "example.com".into(),
            record_type: "A".into(),
            hops: Vec::new(),
            delegation: Delegation {
                parent_zone: "com.".into(),
                parent_server: "parent".into(),
                parent_ns: names(parent),
                apex_server: "auth".into(),
                apex_ns: Some(names(apex)),
            },
            parent_check: None,
            servers,
        }
    }

    fn answered(ns: &str, last_octet: u8) -> ServerAnswer {
        ServerAnswer {
            server: ns.into(),
            response: Some(Response {
                address: "192.0.2.1:53".parse().unwrap(),
                rcode: "NoError".into(),
                authoritative: true,
                answers: vec![Record {
                    name: "example.com.".into(),
                    ttl: 60,
                    record_type: "A".into(),
                    data: format!("192.0.2.{last_octet}"),
                }],
                authority: Vec::new(),
            }),
            errors: Vec::new(),
        }
    }

    fn parent(label: &str, ns: Result<&[&str], &str>) -> ParentServer {
        ParentServer {
            server: label.into(),
            address: "192.0.2.1:53".parse().unwrap(),
            result: ns.map_err(String::from).map(|ns| ParentAnswer {
                rcode: "NoError".into(),
                authoritative: false,
                ns: names(ns),
            }),
        }
    }

    const NS: &[&str] = &["ns1.test.", "ns2.test."];

    #[test]
    fn consistent_result_has_no_problems() {
        let mut r = report(NS, NS, vec![answered("ns1.test.", 7), answered("ns2.test.", 7)]);
        r.parent_check =
            Some(vec![parent("a.gtld.", Ok(&["ns1.test."])), parent("b.gtld.", Err("timeout"))]);
        assert!(r.problems(Some("192.0.2.7")).is_empty());
    }

    #[test]
    fn reports_each_kind_of_problem() {
        let failed =
            ServerAnswer { server: "ns3.test.".into(), response: None, errors: vec!["timeout".into()] };
        let mut r = report(
            &["ns1.test."],
            &["ns2.test."],
            vec![answered("ns1.test.", 7), answered("ns2.test.", 8), failed],
        );
        r.parent_check =
            Some(vec![parent("a.gtld.", Ok(&["ns1.test."])), parent("b.gtld.", Ok(&["ns2.test."]))]);
        assert_eq!(
            r.problems(Some("192.0.2.7")),
            [
                "parent and apex NS sets differ",
                "parent-zone servers disagree on the NS set",
                "ns2.test does not return 192.0.2.7",
                "ns3.test did not answer",
                "authoritative servers return different answers",
            ]
        );
    }

    #[test]
    fn servers_agreeing_on_the_old_value_fail_expect() {
        let r = report(NS, NS, vec![answered("ns1.test.", 7), answered("ns2.test.", 7)]);
        assert!(r.problems(None).is_empty());
        assert_eq!(r.problems(Some("192.0.2.9")).len(), 2);
        assert_eq!(report(NS, NS, Vec::new()).problems(None), ["no authoritative server to query"]);
    }

    #[test]
    fn a_name_that_is_not_a_zone_apex_has_no_delegation_problem() {
        let mut r = report(NS, NS, vec![answered("ns1.test.", 7)]);
        r.delegation.apex_ns = None;
        assert!(r.problems(None).is_empty());
    }

    #[test]
    fn expected_value_matching() {
        assert!(matches(false, "1 smtp.Google.com.", "1 smtp.google.com"));
        assert!(matches(false, "github.com.", "GitHub.com"));
        assert!(!matches(true, "v=spf1 -all", "V=spf1 -all"));
        assert!(matches(true, "v=spf1 -all", "v=spf1 -all"));
    }
}
