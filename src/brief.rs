//! The default text report: which servers were asked and what they answered.
//! `-v` prints the full report from `detail.rs` instead.

use std::collections::HashSet;
use std::fmt::Write;

use dnschk_core::{ParentServer, Report, ServerAnswer, parent_ns_sets};

pub fn report(r: &Report) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "{} {}", trim(&r.name), r.record_type);
    let hops: Vec<&str> = r.hops.iter().map(|h| trim(&h.server)).collect();
    if !hops.is_empty() {
        let _ = writeln!(o, "via {}", hops.join(" -> "));
    }
    if r.delegation.matches() == Some(false) {
        let _ = writeln!(
            o,
            "note: parent and apex NS sets differ (parent: {}; apex: {})",
            hosts(&r.delegation.parent_ns),
            hosts(r.delegation.apex_ns.as_deref().unwrap_or_default())
        );
    }
    if let Some(polls) = &r.parent_check {
        parent_check(&mut o, trim(&r.delegation.parent_zone), polls);
    }
    o.push('\n');
    for server in &r.servers {
        auth(&mut o, &r.record_type, server);
    }
    o.push('\n');
    let _ = writeln!(o, "{}", summary(&r.servers));
    o
}

fn trim(s: &str) -> &str {
    s.strip_suffix('.').unwrap_or(s)
}

fn hosts(names: &[String]) -> String {
    names.iter().map(|n| trim(n)).collect::<Vec<_>>().join(", ")
}

fn parent_check(o: &mut String, zone: &str, polls: &[ParentServer]) {
    let answered = polls.iter().filter(|p| p.result.is_ok()).count();
    let failed = polls.len() - answered;
    let distinct = parent_ns_sets(polls);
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
                    let _ = writeln!(o, "  {}: {}", trim(&p.server), hosts(&r.ns));
                }
            }
        }
    }
    if failed > 0 {
        let _ = writeln!(o, "  ({failed} {zone} server(s) did not respond)");
    }
}

fn auth(o: &mut String, qtype: &str, server: &ServerAnswer) {
    let _ = writeln!(o, "{}", trim(&server.server));
    let Some(resp) = &server.response else {
        let _ = writeln!(o, "  failed: {}", server.errors.join("; "));
        return;
    };
    if resp.answers.is_empty() {
        if resp.rcode == "NoError" {
            let _ = writeln!(o, "  (no answer)");
        } else {
            let _ = writeln!(o, "  (no answer, {})", resp.rcode);
        }
    }
    for r in &resp.answers {
        // a CNAME in front of the answer, say: name the type.
        if r.record_type == qtype {
            let _ = writeln!(o, "  {}", r.data);
        } else {
            let _ = writeln!(o, "  {} {}", r.record_type, r.data);
        }
    }
}

fn summary(servers: &[ServerAnswer]) -> String {
    let sets: HashSet<Vec<&str>> = servers
        .iter()
        .filter_map(ServerAnswer::data)
        .map(|mut v| {
            v.sort();
            v
        })
        .collect();
    let answered = servers.iter().filter(|p| p.response.is_some()).count();
    let mut s = format!("{answered} of {} servers answered", servers.len());
    if answered > 1 {
        s.push_str(if sets.len() == 1 { ", all agree" } else { ", answers DIFFER" });
    }
    s
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use dnschk_core::{Delegation, Hop, ParentAnswer, Record, Response};

    pub(crate) fn names(ns: &[&str]) -> Vec<String> {
        ns.iter().map(|s| s.to_string()).collect()
    }

    pub(crate) fn hop(server: &str) -> Hop {
        Hop {
            server: server.into(),
            address: "192.0.2.1:53".parse().unwrap(),
            name: "example.com.".into(),
            record_type: "NS".into(),
            rcode: "NoError".into(),
            authoritative: false,
            answers: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
            skipped: Vec::new(),
            sub_chains: Vec::new(),
        }
    }

    pub(crate) fn a_record(last_octet: u8) -> Record {
        Record {
            name: "example.com.".into(),
            ttl: 60,
            record_type: "A".into(),
            data: format!("192.0.2.{last_octet}"),
        }
    }

    pub(crate) fn answered(ns: &str, last_octet: u8) -> ServerAnswer {
        ServerAnswer {
            server: ns.into(),
            response: Some(Response {
                address: "192.0.2.1:53".parse().unwrap(),
                rcode: "NoError".into(),
                authoritative: true,
                answers: vec![a_record(last_octet)],
                authority: Vec::new(),
            }),
            errors: Vec::new(),
        }
    }

    pub(crate) fn failed(ns: &str, error: &str) -> ServerAnswer {
        ServerAnswer { server: ns.into(), response: None, errors: vec![error.into()] }
    }

    pub(crate) fn parent(label: &str, ns: Result<&[&str], &str>) -> ParentServer {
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

    pub(crate) fn sample(parent: &[&str], apex: &[&str], servers: Vec<ServerAnswer>) -> Report {
        Report {
            name: "example.com".into(),
            record_type: "A".into(),
            hops: vec![hop("a.root-servers.net"), hop("ns1.test.")],
            delegation: Delegation {
                parent_zone: "com.".into(),
                parent_server: "a.gtld.".into(),
                parent_ns: names(parent),
                apex_server: "ns1.test.".into(),
                apex_ns: Some(names(apex)),
            },
            parent_check: None,
            servers,
        }
    }

    const NS: &[&str] = &["ns1.test.", "ns2.test."];

    #[test]
    fn report_lists_hostnames_and_answers() {
        let r = sample(NS, NS, vec![answered("ns1.test.", 7), answered("ns2.test.", 7)]);
        assert_eq!(
            report(&r),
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
        let r = sample(
            &["ns1.test."],
            &["ns2.test."],
            vec![
                answered("ns1.test.", 7),
                answered("ns2.test.", 8),
                failed("ns3.test.", "192.0.2.3:53: timeout"),
            ],
        );
        let text = report(&r);
        assert!(text.contains("note: parent and apex NS sets differ (parent: ns1.test; apex: ns2.test)"));
        assert!(text.contains("ns3.test\n  failed: 192.0.2.3:53: timeout\n"));
        assert!(text.ends_with("2 of 3 servers answered, answers DIFFER\n"));
    }

    #[test]
    fn other_record_types_are_named_and_empty_answers_marked() {
        let mut with_cname = answered("ns1.test.", 7);
        let mut empty = answered("ns2.test.", 7);
        if let (Some(a), Some(b)) = (&mut with_cname.response, &mut empty.response) {
            a.answers.insert(0, Record {
                name: "example.com.".into(),
                ttl: 60,
                record_type: "CNAME".into(),
                data: "other.test.".into(),
            });
            b.answers.clear();
            b.rcode = "NXDomain".into();
        }
        let text = report(&sample(NS, NS, vec![with_cname, empty]));
        assert!(text.contains("ns1.test\n  CNAME other.test.\n  192.0.2.7\n"));
        assert!(text.contains("ns2.test\n  (no answer, NXDomain)\n"));
    }

    #[test]
    fn parent_check_is_one_line_when_servers_agree() {
        let mut o = String::new();
        let agree = [
            parent("a.gtld.", Ok(NS)),
            parent("b.gtld.", Ok(NS)),
            parent("c.gtld.", Err("timeout")),
        ];
        parent_check(&mut o, "com", &agree);
        assert_eq!(
            o,
            "parent NS: all 2 com servers agree (ns1.test, ns2.test)\n  (1 com server(s) did not respond)\n"
        );

        let mut o = String::new();
        let differ = [parent("a.gtld.", Ok(&["ns1.test."])), parent("b.gtld.", Ok(&["ns2.test."]))];
        parent_check(&mut o, "com", &differ);
        assert_eq!(o, "parent NS: com servers DISAGREE\n  a.gtld: ns1.test\n  b.gtld: ns2.test\n");
    }
}
