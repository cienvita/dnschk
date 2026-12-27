//! What `--strict` and `--wait` check: the reasons a result does not count
//! as consistent. An empty list means every check passed.

use std::collections::HashSet;

use hickory_client::proto::rr::RecordType;

use crate::brief::{delegation_difference, host};
use crate::{AuthPoll, ChainResult, ParentPoll, distinct_ns_sets};

pub fn problems(
    qtype: RecordType,
    chain: &ChainResult,
    parent_polls: Option<&[ParentPoll]>,
    auth_polls: &[AuthPoll],
    expect: Option<&str>,
) -> Vec<String> {
    let mut out = Vec::new();

    if delegation_difference(chain).is_some() {
        out.push("parent and apex NS sets differ".into());
    }
    if let Some(polls) = parent_polls {
        match distinct_ns_sets(polls).len() {
            0 => out.push("no parent-zone server returned an NS set".into()),
            1 => {}
            _ => out.push("parent-zone servers disagree on the NS set".into()),
        }
    }

    if auth_polls.is_empty() {
        out.push("no authoritative server to query".into());
    }
    let mut sets: HashSet<Vec<String>> = HashSet::new();
    for p in auth_polls {
        let Some((_, resp)) = &p.response else {
            out.push(format!("{} did not answer", host(&p.ns)));
            continue;
        };
        let mut data: Vec<String> = resp.answers.iter().map(|r| r.data().to_string()).collect();
        if let Some(want) = expect {
            if !data.iter().any(|d| matches(qtype, d, want)) {
                out.push(format!("{} does not return {want}", host(&p.ns)));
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

/// Whether record data `have` is the value the user asked for. Host names
/// compare without case and without the trailing dot; TXT data is exact.
fn matches(qtype: RecordType, have: &str, want: &str) -> bool {
    if qtype == RecordType::TXT {
        return have == want;
    }
    let norm = |s: &str| s.trim().trim_end_matches('.').to_ascii_lowercase();
    norm(have) == norm(want)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::brief::tests::{answered, chain, name, parent};

    const A: RecordType = RecordType::A;

    fn ok_chain() -> ChainResult {
        chain(&["ns1.test.", "ns2.test."], &["ns1.test.", "ns2.test."])
    }

    #[test]
    fn consistent_result_has_no_problems() {
        let polls = [answered("ns1.test.", 7), answered("ns2.test.", 7)];
        let parents = [parent("a.gtld.", Ok(&["ns1.test."])), parent("b.gtld.", Err("timeout"))];
        assert!(problems(A, &ok_chain(), Some(&parents), &polls, Some("192.0.2.7")).is_empty());
    }

    #[test]
    fn reports_each_kind_of_problem() {
        let failed = AuthPoll { ns: name("ns3.test."), response: None, errors: vec!["timeout".into()] };
        let polls = [answered("ns1.test.", 7), answered("ns2.test.", 8), failed];
        let parents = [parent("a.gtld.", Ok(&["ns1.test."])), parent("b.gtld.", Ok(&["ns2.test."]))];
        let c = chain(&["ns1.test."], &["ns2.test."]);
        assert_eq!(
            problems(A, &c, Some(&parents), &polls, Some("192.0.2.7")),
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
        let polls = [answered("ns1.test.", 7), answered("ns2.test.", 7)];
        assert!(problems(A, &ok_chain(), None, &polls, None).is_empty());
        assert_eq!(problems(A, &ok_chain(), None, &polls, Some("192.0.2.9")).len(), 2);
        assert_eq!(problems(A, &ok_chain(), None, &[], None), ["no authoritative server to query"]);
    }

    #[test]
    fn expected_value_matching() {
        assert!(matches(RecordType::MX, "1 smtp.Google.com.", "1 smtp.google.com"));
        assert!(matches(RecordType::CNAME, "github.com.", "GitHub.com"));
        assert!(!matches(RecordType::TXT, "v=spf1 -all", "V=spf1 -all"));
        assert!(matches(RecordType::TXT, "v=spf1 -all", "v=spf1 -all"));
    }
}
