use std::collections::HashSet;

use hickory_client::proto::rr::{Name, Record, RecordType};
use serde_json::{Value, json};

use crate::{AuthPoll, ChainResult, ParentPoll, Step, distinct_ns_sets, extract_ns_names};

pub fn report(
    name: &Name,
    qtype: RecordType,
    chain: &ChainResult,
    parents: Option<&[ParentPoll]>,
    auths: &[AuthPoll],
) -> Value {
    json!({
        "name": name.to_string(),
        "type": qtype.to_string(),
        "chain": steps(&chain.steps),
        "delegation": delegation(chain),
        "parent_check": parents.map(parent_check),
        "servers": auths.iter().map(auth).collect::<Vec<_>>(),
    })
}

pub fn failure(name: &Name, qtype: RecordType, error: &str) -> Value {
    json!({
        "name": name.to_string(),
        "type": qtype.to_string(),
        "error": error,
    })
}

fn record(r: &Record) -> Value {
    json!({
        "name": r.name().to_string(),
        "ttl": r.ttl(),
        "type": r.record_type().to_string(),
        "data": r.data().to_string(),
    })
}

fn records(rs: &[Record]) -> Vec<Value> {
    rs.iter().map(record).collect()
}

fn steps(steps: &[Step]) -> Vec<Value> {
    steps.iter().map(step).collect()
}

/// Referral and glue records are left out, only the zone referred to is kept:
/// they are most of the text report and the final NS sets are in `delegation`.
fn step(s: &Step) -> Value {
    let referral = s
        .authority
        .iter()
        .find(|r| r.record_type() == RecordType::NS)
        .filter(|_| s.answers.is_empty());
    json!({
        "server": s.server_label,
        "address": s.server_addr.to_string(),
        "name": s.qname.to_string(),
        "type": s.qtype.to_string(),
        "rcode": format!("{:?}", s.rcode),
        "authoritative": s.aa,
        "answers": records(&s.answers),
        "referral": referral.map(|r| r.name().to_string()),
        "skipped": s.skipped.iter().map(|(label, addr, why)| json!({
            "server": label,
            "address": addr.to_string(),
            "reason": why,
        })).collect::<Vec<_>>(),
        "sub_chains": s.sub.iter().map(|(ns, sub)| json!({
            "name": ns.to_string(),
            "chain": steps(sub),
        })).collect::<Vec<_>>(),
    })
}

/// `apex` and `match` are null when the name is not a zone apex.
fn delegation(chain: &ChainResult) -> Value {
    let apex = extract_ns_names(&chain.apex_answer);
    let matches = (!apex.is_empty()).then(|| {
        apex.iter().collect::<HashSet<_>>() == chain.parent_ns.iter().collect::<HashSet<_>>()
    });
    json!({
        "parent": ns_set(&chain.parent_label, &chain.parent_ns),
        "apex": matches.map(|_| ns_set(&chain.auth_label, &apex)),
        "match": matches,
    })
}

fn ns_set(server: &str, ns: &[Name]) -> Value {
    let mut ns: Vec<String> = ns.iter().map(Name::to_string).collect();
    ns.sort();
    json!({ "server": server, "ns": ns })
}

/// `agree` is null when no server responded.
fn parent_check(polls: &[ParentPoll]) -> Value {
    let agree = match distinct_ns_sets(polls).len() {
        0 => None,
        n => Some(n == 1),
    };
    let servers: Vec<Value> = polls
        .iter()
        .map(|p| {
            let ok = p.result.as_ref().ok();
            json!({
                "server": p.label,
                "address": p.addr.to_string(),
                "rcode": ok.map(|r| format!("{:?}", r.rcode)),
                "authoritative": ok.map(|r| r.aa),
                "ns": ok.map(|r| &r.ns),
                "error": p.result.as_ref().err(),
            })
        })
        .collect();
    json!({ "agree": agree, "servers": servers })
}

/// The response fields are null when no address answered. `soa` is only set
/// for an empty answer.
fn auth(p: &AuthPoll) -> Value {
    let resp = p.response.as_ref();
    let soa = resp
        .filter(|(_, r)| r.answers.is_empty())
        .and_then(|(_, r)| r.authority.iter().find(|r| r.record_type() == RecordType::SOA));
    json!({
        "server": p.ns.to_string(),
        "address": resp.map(|(addr, _)| addr.to_string()),
        "rcode": resp.map(|(_, r)| format!("{:?}", r.rcode)),
        "authoritative": resp.map(|(_, r)| r.aa),
        "answers": resp.map(|(_, r)| records(&r.answers)),
        "soa": soa.map(record),
        "errors": p.errors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DnsResp, ParentNs};
    use hickory_client::proto::op::ResponseCode;
    use hickory_client::proto::rr::RData;
    use hickory_client::proto::rr::rdata::{A, NS};
    use std::str::FromStr;

    fn name(s: &str) -> Name {
        Name::from_str(s).unwrap()
    }

    fn ns_record(target: &str) -> Record {
        Record::from_rdata(name("example.com."), 300, RData::NS(NS(name(target))))
    }

    fn chain(parent: &[&str], apex: &[&str]) -> ChainResult {
        ChainResult {
            steps: Vec::new(),
            parent_ns: parent.iter().map(|s| name(s)).collect(),
            parent_glue: Vec::new(),
            apex_answer: apex.iter().map(|s| ns_record(s)).collect(),
            auth_label: "auth".into(),
            parent_label: "parent".into(),
            parent_servers: Vec::new(),
        }
    }

    fn parent(ns: Result<&[&str], &str>) -> ParentPoll {
        ParentPoll {
            label: "p".into(),
            addr: "192.0.2.1:53".parse().unwrap(),
            result: ns.map_err(String::from).map(|ns| ParentNs {
                rcode: ResponseCode::NoError,
                aa: false,
                ns: ns.iter().map(|s| s.to_string()).collect(),
            }),
        }
    }

    #[test]
    fn step_names_the_zone_referred_to() {
        let mut s = Step {
            server_label: "tld".into(),
            server_addr: "192.0.2.1:53".parse().unwrap(),
            qname: name("example.com."),
            qtype: RecordType::NS,
            rcode: ResponseCode::NoError,
            aa: false,
            answers: Vec::new(),
            authority: vec![ns_record("a.test.")],
            additional: Vec::new(),
            skipped: Vec::new(),
            sub: Vec::new(),
        };
        assert_eq!(step(&s)["referral"], "example.com.");
        s.answers = vec![ns_record("a.test.")];
        assert!(step(&s)["referral"].is_null());
    }

    #[test]
    fn delegation_compares_ns_sets_in_any_order() {
        let same = delegation(&chain(&["a.test.", "b.test."], &["b.test.", "a.test."]));
        assert_eq!(same["match"], true);
        assert_eq!(same["apex"]["ns"], json!(["a.test.", "b.test."]));
        let differs = delegation(&chain(&["a.test."], &["b.test."]));
        assert_eq!(differs["match"], false);
    }

    #[test]
    fn delegation_is_null_for_non_apex() {
        let d = delegation(&chain(&["a.test."], &[]));
        assert!(d["match"].is_null());
        assert!(d["apex"].is_null());
        assert_eq!(d["parent"]["ns"], json!(["a.test."]));
    }

    #[test]
    fn parent_check_agreement() {
        let a = || parent(Ok(&["a.test."]));
        let b = || parent(Ok(&["b.test."]));
        let failed = || parent(Err("timeout"));
        assert_eq!(parent_check(&[a(), a(), failed()])["agree"], true);
        assert_eq!(parent_check(&[a(), b()])["agree"], false);
        let none = parent_check(&[failed()]);
        assert!(none["agree"].is_null());
        assert!(none["servers"][0]["ns"].is_null());
        assert_eq!(none["servers"][0]["error"], "timeout");
    }

    #[test]
    fn auth_response_and_failure() {
        let answer = Record::from_rdata(name("example.com."), 60, RData::A(A::new(192, 0, 2, 7)));
        let ok = auth(&AuthPoll {
            ns: name("ns.test."),
            response: Some((
                "192.0.2.1:53".parse().unwrap(),
                DnsResp {
                    rcode: ResponseCode::NoError,
                    aa: true,
                    answers: vec![answer],
                    authority: Vec::new(),
                    additional: Vec::new(),
                },
            )),
            errors: Vec::new(),
        });
        assert_eq!(ok["rcode"], "NoError");
        assert_eq!(
            ok["answers"],
            json!([{ "name": "example.com.", "ttl": 60, "type": "A", "data": "192.0.2.7" }])
        );
        let failed = auth(&AuthPoll {
            ns: name("ns.test."),
            response: None,
            errors: vec!["timeout".into()],
        });
        assert!(failed["answers"].is_null());
        assert_eq!(failed["errors"], json!(["timeout"]));
    }
}
