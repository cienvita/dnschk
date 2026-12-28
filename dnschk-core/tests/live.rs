//! A few checks against the real root, TLD and authoritative servers, to
//! show that what the mock servers in src/mock.rs assume still holds.
//!
//! They are ignored by default so that `cargo test` needs no network and
//! sends nothing to public DNS servers. Run them with:
//!
//!     cargo test -p dnschk-core -- --ignored
//!
//! which also runs the comparison of the mock servers with real ones (in
//! src/mock.rs). Keep them few (the three here send about 30 queries) and assert the
//! shape of a result, not its values: these records are not ours.

use dnschk_core::{Error, Options, check};

#[tokio::test]
#[ignore = "queries public DNS servers"]
async fn example_com_is_served_consistently() {
    let report = check("example.com", "A", &Options::default()).await.unwrap();

    assert!(report.hops.len() >= 3, "root, com and example.com: {:?}", report.hops);
    assert!(report.hops[0].server.ends_with(".root-servers.net"));
    assert!(report.hops.last().unwrap().authoritative);
    assert_eq!(report.delegation.parent_zone, "com.");
    assert_eq!(report.delegation.matches(), Some(true));

    assert!(report.servers.len() >= 2, "{:?}", report.servers);
    for server in &report.servers {
        let response = server.response.as_ref().unwrap_or_else(|| panic!("{server:?}"));
        assert!(response.authoritative, "{server:?}");
        assert!(response.answers.iter().any(|r| r.record_type == "A"), "{server:?}");
    }
    assert_eq!(report.problems(None), Vec::<String>::new());
}

#[tokio::test]
#[ignore = "queries public DNS servers"]
async fn the_com_servers_agree_on_the_delegation_of_example_com() {
    let mut options = Options::default();
    options.parent_ns = true;
    let report = check("example.com", "NS", &options).await.unwrap();

    let parents = report.parent_check.as_ref().unwrap();
    assert!(parents.len() >= 2, "{parents:?}");
    // one that timed out is fine; those that answered must agree.
    let answered = parents.iter().filter(|p| p.result.is_ok()).count();
    assert!(answered * 2 > parents.len(), "{parents:?}");
    assert_eq!(dnschk_core::parent_ns_sets(parents).len(), 1, "{parents:?}");
}

#[tokio::test]
#[ignore = "queries public DNS servers"]
async fn a_name_under_a_tld_that_does_not_exist_fails_at_the_root() {
    // .invalid is reserved (RFC 2606) and never delegated.
    match check("dnschk-test.invalid", "A", &Options::default()).await {
        Err(Error::Walk(message)) => assert!(message.contains("NXDomain"), "{message}"),
        other => panic!("expected the walk to fail, got {other:?}"),
    }
}
