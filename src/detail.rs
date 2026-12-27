//! The `-v` text report: every response in full.

use std::fmt::Write;

use dnschk_core::{Hop, ParentServer, Report, ServerAnswer, parent_ns_sets};

pub fn report(r: &Report) -> String {
    let mut o = String::new();
    let (name, qtype) = (&r.name, &r.record_type);

    let _ = writeln!(o, "== phase 1: walk delegation chain (NS {name}) ==\n");
    query_trace(&mut o, &r.hops);
    o.push('\n');
    hops(&mut o, &r.hops, 0);
    delegation_note(&mut o, r);

    if let Some(polls) = &r.parent_check {
        let zone = &r.delegation.parent_zone;
        let _ = writeln!(o, "== parent-zone check: NS {name} across all {zone} servers ==\n");
        parent_check(&mut o, polls);
    }

    let _ = writeln!(o, "== phase 2: query each authoritative server ({qtype} {name}) ==\n");
    if r.servers.is_empty() {
        let _ = writeln!(o, "(no apex NS records returned; nothing to poll)");
    }
    for server in &r.servers {
        auth(&mut o, qtype, server);
        o.push('\n');
    }
    o
}

fn aa(authoritative: bool) -> &'static str {
    if authoritative { " AA" } else { "" }
}

fn classify(h: &Hop) -> &'static str {
    if !h.answers.is_empty() {
        "ANSWER"
    } else if h.authority.iter().any(|r| r.record_type == "NS") {
        "referral"
    } else {
        "no-data"
    }
}

fn query_trace(o: &mut String, hops: &[Hop]) {
    let _ = writeln!(o, "queries made ({}):", hops.len());
    for (i, h) in hops.iter().enumerate() {
        let _ = writeln!(
            o,
            "  {i}. {} ({}) -> {} rcode={}{}",
            h.server,
            h.address,
            classify(h),
            h.rcode,
            aa(h.authoritative)
        );
        for s in &h.skipped {
            let _ = writeln!(o, "       fallback past {} ({}): {}", s.server, s.address, s.reason);
        }
    }
}

fn hops(o: &mut String, hops_: &[Hop], indent: usize) {
    let pad = " ".repeat(indent);
    for (i, h) in hops_.iter().enumerate() {
        let _ = writeln!(
            o,
            "{pad}[{i}] queried {} ({}) for {} {}  rcode={}{}",
            h.server,
            h.address,
            h.name,
            h.record_type,
            h.rcode,
            aa(h.authoritative)
        );
        for s in &h.skipped {
            let _ = writeln!(o, "{pad}    (failed over from {} {}: {})", s.server, s.address, s.reason);
        }
        let sections = [
            ("ANSWER (records returned by this server)", &h.answers),
            ("AUTHORITY (referral list returned by this server, not queried)", &h.authority),
            ("ADDITIONAL (glue records returned by this server, not queried)", &h.additional),
        ];
        for (title, records) in sections {
            if !records.is_empty() {
                let _ = writeln!(o, "{pad}  {title}:");
                for r in records {
                    let _ = writeln!(o, "{pad}    {r}");
                }
            }
        }
        for sub in &h.sub_chains {
            let _ = writeln!(o, "{pad}  -- no glue for {}, resolving from root --", sub.name);
            hops(o, &sub.hops, indent + 4);
        }
        o.push('\n');
    }
}

fn delegation_note(o: &mut String, r: &Report) {
    let d = &r.delegation;
    let Some(apex) = &d.apex_ns else {
        let _ = writeln!(
            o,
            "note: queried name is not a zone apex; using parent's delegation NS ({}) as the authoritative set\n",
            d.parent_server
        );
        return;
    };
    if *apex == d.parent_ns {
        return;
    }
    let _ = writeln!(o, "note: parent delegation NS set differs from apex NS RRset");
    let _ = writeln!(o, "  parent ({}):", d.parent_server);
    for n in &d.parent_ns {
        let _ = writeln!(o, "    {n}");
    }
    let _ = writeln!(o, "  apex (from {}):", d.apex_server);
    for n in apex {
        let _ = writeln!(o, "    {n}");
    }
    o.push('\n');
}

fn parent_check(o: &mut String, polls: &[ParentServer]) {
    if polls.is_empty() {
        let _ = writeln!(o, "(no parent-zone servers captured; nothing to check)\n");
        return;
    }
    for p in polls {
        match &p.result {
            Ok(r) => {
                let _ = writeln!(
                    o,
                    "[{} {}] rcode={}{} {} NS record(s)",
                    p.server,
                    p.address,
                    r.rcode,
                    aa(r.authoritative),
                    r.ns.len()
                );
                if r.ns.is_empty() {
                    let _ = writeln!(o, "  (no NS records)");
                }
                for n in &r.ns {
                    let _ = writeln!(o, "  {n}");
                }
            }
            Err(e) => {
                let _ = writeln!(o, "[{} {}] {e}", p.server, p.address);
            }
        }
        o.push('\n');
    }

    let answered = polls.iter().filter(|p| p.result.is_ok()).count();
    let failed = polls.len() - answered;
    let distinct = parent_ns_sets(polls);
    match distinct.len() {
        0 => {
            let _ = writeln!(o, "no parent-zone server returned an NS set");
        }
        1 => {
            let _ = writeln!(
                o,
                "all {answered} responding parent-zone server(s) agree on the NS set ({} record(s))",
                distinct.iter().next().map(|s| s.len()).unwrap_or(0)
            );
        }
        n => {
            let _ = writeln!(o, "parent-zone servers DISAGREE on the NS set ({n} distinct answers):");
            for p in polls {
                if let Ok(r) = &p.result {
                    let _ = writeln!(o, "  {}: {}", p.server, r.ns.join(", "));
                }
            }
        }
    }
    if failed > 0 {
        let _ = writeln!(o, "({failed} parent-zone server(s) did not respond)");
    }
    o.push('\n');
}

fn auth(o: &mut String, qtype: &str, server: &ServerAnswer) {
    let Some(resp) = &server.response else {
        let _ = writeln!(o, "[{}] failed:", server.server);
        for e in &server.errors {
            let _ = writeln!(o, "  {e}");
        }
        return;
    };
    let _ = writeln!(
        o,
        "[{} {}] {qtype} rcode={}{}",
        server.server,
        resp.address,
        resp.rcode,
        aa(resp.authoritative)
    );
    if resp.answers.is_empty() {
        let _ = writeln!(o, "  (no answer)");
        for r in resp.authority.iter().filter(|r| r.record_type == "SOA") {
            let _ = writeln!(o, "  SOA: {r}");
        }
    }
    for r in &resp.answers {
        let _ = writeln!(o, "  {r}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::brief::tests::{a_record, answered, failed, parent, sample};

    #[test]
    fn report_shows_every_section() {
        let mut r = sample(
            &["ns1.test."],
            &["ns1.test."],
            vec![answered("ns1.test.", 7), failed("ns2.test.", "192.0.2.3:53: timeout")],
        );
        r.hops[0].additional = vec![a_record(9)];
        r.parent_check = Some(vec![parent("a.gtld.", Ok(&["ns1.test."]))]);
        let text = report(&r);
        for want in [
            "== phase 1: walk delegation chain (NS example.com) ==\n\nqueries made (2):\n",
            "  0. a.root-servers.net (192.0.2.1:53) -> no-data rcode=NoError\n",
            "[0] queried a.root-servers.net (192.0.2.1:53) for example.com. NS  rcode=NoError\n",
            "  ADDITIONAL (glue records returned by this server, not queried):\n    example.com. 60 IN A 192.0.2.9\n",
            "== parent-zone check: NS example.com across all com. servers ==\n\n[a.gtld. 192.0.2.1:53] rcode=NoError 1 NS record(s)\n  ns1.test.\n",
            "all 1 responding parent-zone server(s) agree on the NS set (1 record(s))\n",
            "== phase 2: query each authoritative server (A example.com) ==\n\n[ns1.test. 192.0.2.1:53] A rcode=NoError AA\n  example.com. 60 IN A 192.0.2.7\n",
            "[ns2.test.] failed:\n  192.0.2.3:53: timeout\n",
        ] {
            assert!(text.contains(want), "missing {want:?} in:\n{text}");
        }
        assert!(!text.contains("note:"));
    }

    #[test]
    fn delegation_notes() {
        let mut r = sample(&["ns1.test."], &["ns2.test."], Vec::new());
        let mut o = String::new();
        delegation_note(&mut o, &r);
        assert_eq!(
            o,
            "note: parent delegation NS set differs from apex NS RRset\n  parent (a.gtld.):\n    ns1.test.\n  apex (from ns1.test.):\n    ns2.test.\n\n"
        );
        r.delegation.apex_ns = None;
        let mut o = String::new();
        delegation_note(&mut o, &r);
        assert!(o.starts_with("note: queried name is not a zone apex;"));
    }
}
