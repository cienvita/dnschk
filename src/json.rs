//! The `--json` document.

use dnschk_core::{Hop, ParentServer, Record, Report, ServerAnswer, parent_ns_sets};
use serde_json::{Value, json};

pub fn report(r: &Report) -> Value {
    json!({
        "name": r.name,
        "type": r.record_type,
        "chain": hops(&r.hops),
        "delegation": delegation(r),
        "parent_check": r.parent_check.as_deref().map(parent_check),
        "servers": r.servers.iter().map(auth).collect::<Vec<_>>(),
    })
}

pub fn failure(name: &str, qtype: &str, error: &str) -> Value {
    json!({
        "name": name,
        "type": qtype.to_ascii_uppercase(),
        "error": error,
    })
}

fn record(r: &Record) -> Value {
    json!({
        "name": r.name,
        "ttl": r.ttl,
        "type": r.record_type,
        "data": r.data,
    })
}

fn records(rs: &[Record]) -> Vec<Value> {
    rs.iter().map(record).collect()
}

fn hops(hops: &[Hop]) -> Vec<Value> {
    hops.iter().map(hop).collect()
}

/// Referral and glue records are left out, only the zone referred to is kept:
/// they are most of the text report and the final NS sets are in `delegation`.
fn hop(h: &Hop) -> Value {
    let referral = h
        .authority
        .iter()
        .find(|r| r.record_type == "NS")
        .filter(|_| h.answers.is_empty());
    json!({
        "server": h.server,
        "address": h.address.to_string(),
        "name": h.name,
        "type": h.record_type,
        "rcode": h.rcode,
        "authoritative": h.authoritative,
        "answers": records(&h.answers),
        "referral": referral.map(|r| &r.name),
        "skipped": h.skipped.iter().map(|s| json!({
            "server": s.server,
            "address": s.address.to_string(),
            "reason": s.reason,
        })).collect::<Vec<_>>(),
        "sub_chains": h.sub_chains.iter().map(|sub| json!({
            "name": sub.name,
            "chain": hops(&sub.hops),
        })).collect::<Vec<_>>(),
    })
}

/// `apex` and `match` are null when the name is not a zone apex.
fn delegation(r: &Report) -> Value {
    let d = &r.delegation;
    json!({
        "parent": { "server": d.parent_server, "ns": d.parent_ns },
        "apex": d.apex_ns.as_ref().map(|ns| json!({ "server": d.apex_server, "ns": ns })),
        "match": d.matches(),
    })
}

/// `agree` is null when no server responded.
fn parent_check(polls: &[ParentServer]) -> Value {
    let agree = match parent_ns_sets(polls).len() {
        0 => None,
        n => Some(n == 1),
    };
    let servers: Vec<Value> = polls
        .iter()
        .map(|p| {
            let ok = p.result.as_ref().ok();
            json!({
                "server": p.server,
                "address": p.address.to_string(),
                "rcode": ok.map(|r| &r.rcode),
                "authoritative": ok.map(|r| r.authoritative),
                "ns": ok.map(|r| &r.ns),
                "error": p.result.as_ref().err(),
            })
        })
        .collect();
    json!({ "agree": agree, "servers": servers })
}

/// The response fields are null when no address answered. `soa` is only set
/// for an empty answer.
fn auth(p: &ServerAnswer) -> Value {
    let resp = p.response.as_ref();
    let soa = resp
        .filter(|r| r.answers.is_empty())
        .and_then(|r| r.authority.iter().find(|r| r.record_type == "SOA"));
    json!({
        "server": p.server,
        "address": resp.map(|r| r.address.to_string()),
        "rcode": resp.map(|r| &r.rcode),
        "authoritative": resp.map(|r| r.authoritative),
        "answers": resp.map(|r| records(&r.answers)),
        "soa": soa.map(record),
        "errors": p.errors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::brief::tests::{answered, failed, parent, sample};
    use crate::brief::tests::hop as sample_hop;

    fn ns_record(target: &str) -> Record {
        Record {
            name: "example.com.".into(),
            ttl: 300,
            record_type: "NS".into(),
            data: target.into(),
        }
    }

    #[test]
    fn hop_names_the_zone_referred_to() {
        let mut h = sample_hop("tld");
        h.authority = vec![ns_record("a.test.")];
        assert_eq!(hop(&h)["referral"], "example.com.");
        h.answers = vec![ns_record("a.test.")];
        assert!(hop(&h)["referral"].is_null());
    }

    #[test]
    fn delegation_reports_match() {
        let same = delegation(&sample(&["a.test.", "b.test."], &["a.test.", "b.test."], Vec::new()));
        assert_eq!(same["match"], true);
        assert_eq!(same["apex"]["ns"], json!(["a.test.", "b.test."]));
        assert_eq!(same["apex"]["server"], "ns1.test.");
        let differs = delegation(&sample(&["a.test."], &["b.test."], Vec::new()));
        assert_eq!(differs["match"], false);
    }

    #[test]
    fn delegation_is_null_for_non_apex() {
        let mut r = sample(&["a.test."], &[], Vec::new());
        r.delegation.apex_ns = None;
        let d = delegation(&r);
        assert!(d["match"].is_null());
        assert!(d["apex"].is_null());
        assert_eq!(d["parent"]["ns"], json!(["a.test."]));
    }

    #[test]
    fn parent_check_agreement() {
        let a = || parent("p", Ok(&["a.test."]));
        let b = || parent("p", Ok(&["b.test."]));
        let down = || parent("p", Err("timeout"));
        assert_eq!(parent_check(&[a(), a(), down()])["agree"], true);
        assert_eq!(parent_check(&[a(), b()])["agree"], false);
        let none = parent_check(&[down()]);
        assert!(none["agree"].is_null());
        assert!(none["servers"][0]["ns"].is_null());
        assert_eq!(none["servers"][0]["error"], "timeout");
    }

    #[test]
    fn auth_response_and_failure() {
        let ok = auth(&answered("ns.test.", 7));
        assert_eq!(ok["rcode"], "NoError");
        assert_eq!(
            ok["answers"],
            json!([{ "name": "example.com.", "ttl": 60, "type": "A", "data": "192.0.2.7" }])
        );
        let down = auth(&failed("ns.test.", "timeout"));
        assert!(down["answers"].is_null());
        assert_eq!(down["errors"], json!(["timeout"]));
    }

    #[test]
    fn document_has_the_documented_fields() {
        let doc = report(&sample(&["a.test."], &["a.test."], vec![answered("ns.test.", 7)]));
        let mut keys: Vec<&String> = doc.as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(keys, ["chain", "delegation", "name", "parent_check", "servers", "type"]);
        assert!(doc["parent_check"].is_null());
        assert_eq!(failure("example.com", "mx", "boom")["type"], "MX");
    }
}
