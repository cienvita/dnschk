mod brief;
mod detail;
mod json;
mod update;

use std::process;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::Parser;
use dnschk_core::{Error, Options};
use tokio::time::sleep;

const WAIT_INTERVAL: Duration = Duration::from_secs(5);
const EXIT_USAGE: i32 = 2;
const EXIT_INCONSISTENT: i32 = 3;

// stdout and stderr writes that ignore errors. println! panics when the
// reader has gone away (`dnschk ... | head -1`); the checks should run to
// the end regardless, so that the exit code still reports their result.
macro_rules! say {
    ($($arg:tt)*) => {{ use std::io::Write; let _ = writeln!(std::io::stdout(), $($arg)*); }};
}
macro_rules! sayn {
    ($($arg:tt)*) => {{ use std::io::Write; let _ = write!(std::io::stdout(), $($arg)*); }};
}
macro_rules! note {
    ($($arg:tt)*) => {{ use std::io::Write; let _ = writeln!(std::io::stderr(), $($arg)*); }};
}

const AFTER_HELP: &str = "Exit codes: 0 success, 1 the chain walk failed, 2 bad usage, \
                          3 a --strict check failed.";

const AFTER_LONG_HELP: &str = "\
Examples:
  dnschk example.com
      A records from every authoritative server
  dnschk example.com MX
      another record type
  dnschk -n example.com NS
      after changing nameservers at the registrar
  dnschk -v example.com
      every response in full
  dnschk --strict example.com
      exit 3 unless all servers answer and agree
  dnschk --expect 192.0.2.7 example.com
      exit 3 unless every server returns 192.0.2.7
  dnschk --wait=600 --expect 192.0.2.7 example.com && ./deploy.sh
      block until the new record is served everywhere
  dnschk --json example.com | jq -e '.problems == []'
      machine-readable verdict

Output:
  The report goes to stdout: the servers the walk went through, then each
  authoritative server with the record data it returned, then one line
  saying how many answered and whether they agree. Progress (-v), --wait
  retries and failed --strict checks go to stderr.

  Servers that all still serve an old value agree with each other. To check
  that a change has arrived, name the new value with --expect.

JSON (--json): one document on stdout.
  name, type      what was asked
  chain[]         the walk from a root server: server, address, rcode,
                  authoritative, answers[], referral (zone referred to),
                  skipped[] (servers that failed before this one answered)
  delegation      parent {server, ns[]}, apex {server, ns[]}, match;
                  apex and match are null if the name is not a zone apex
  parent_check    null without -n, else agree and servers[] {server,
                  address, ns[] or error}
  servers[]       each authoritative server: server, address, rcode,
                  authoritative, answers[] {name, ttl, type, data}, soa
                  (set for an empty answer), errors[]; address, rcode and
                  answers are null if the server did not answer
  problems[]      failed --strict checks as text, listed with or without
                  --strict; empty means a clean result
  error           present instead of chain, delegation, parent_check and
                  servers when the chain walk failed

Exit codes:
  0  success (with --strict, --expect or --wait: every check passed)
  1  the chain walk failed, e.g. the domain does not exist
  2  bad usage
  3  a --strict check failed (with --wait: still failing at the time limit)";

/// Walk DNS delegation from a root server to the authoritative servers and
/// query each authoritative server directly, bypassing resolver caches.
/// Useful for verifying a record right after changing it.
///
/// Every query goes straight to a root, TLD or authoritative server picked
/// from the previous referral, so no resolver cache sits between you and the
/// authoritative answer. Nothing is cached between runs either.
#[derive(Parser, Debug)]
#[command(
    name = "dnschk",
    version,
    arg_required_else_help = true,
    max_term_width = 80,
    after_help = AFTER_HELP,
    after_long_help = AFTER_LONG_HELP
)]
struct Cli {
    /// Domain name to check
    #[arg(required_unless_present = "update")]
    domain: Option<String>,

    /// Record type: A, AAAA, NS, MX, TXT, CNAME, SOA, PTR, SRV, CAA, ...
    ///
    /// Case does not matter. ANY is accepted, but most servers refuse it
    /// (RFC 8482).
    #[arg(value_name = "TYPE", default_value = "A")]
    qtype: String,

    /// Print every response in full and log each server attempt to stderr
    ///
    /// Replaces the short report with the referral lists, glue records,
    /// TTLs, server addresses and response codes of every query.
    #[arg(short, long)]
    verbose: bool,

    /// Also check that every parent-zone server gives the same NS delegation
    ///
    /// Queries each server of the parent zone (e.g. all 13 .com servers) for
    /// the NS records of the domain. Useful right after changing nameservers
    /// at the registrar. Parent servers that do not respond are reported but
    /// do not fail --strict; servers that disagree do.
    #[arg(short = 'n', long)]
    parent_ns: bool,

    /// Print the result as one JSON document on stdout
    ///
    /// The fields are described at the end of this help.
    #[arg(long)]
    json: bool,

    /// Exit 3 unless every authoritative server answers and all agree
    ///
    /// The checks: every authoritative server answered; all returned the
    /// same records; the parent's NS set equals the apex NS set; with -n,
    /// the parent-zone servers agree. Each failed check is named on stderr.
    #[arg(long)]
    strict: bool,

    /// Also require every server to return VALUE; implies --strict
    ///
    /// VALUE is the record data as the report prints it, e.g. 192.0.2.7 or
    /// '10 mail.example.com'. Host names match without case and without the
    /// trailing dot; TXT data must match exactly.
    #[arg(long, value_name = "VALUE", allow_hyphen_values = true)]
    expect: Option<String>,

    /// Retry until the --strict checks pass; implies --strict
    ///
    /// Repeats the whole check every 5 s for up to SECS seconds (300 if no
    /// value is given; the = is required). A failed chain walk is retried
    /// too. The reason for each retry goes to stderr, the report of the last
    /// attempt to stdout.
    #[arg(
        long,
        value_name = "SECS",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "300"
    )]
    wait: Option<u64>,

    /// Replace this binary with the latest GitHub release
    #[arg(long, exclusive = true)]
    update: bool,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    if cli.update {
        if let Err(e) = update::run() {
            note!("update failed: {e}");
            process::exit(1);
        }
        return;
    }
    let name = cli.domain.expect("clap requires a domain unless --update is given");
    let expect = cli.expect;
    let wait = cli.wait.map(Duration::from_secs);
    let strict = cli.strict || expect.is_some() || wait.is_some();

    let mut options = Options::default();
    options.parent_ns = cli.parent_ns;
    if cli.verbose {
        options.trace = Some(Arc::new(|line: &str| note!("{line}")));
    }

    let started = Instant::now();
    let deadline = wait.map(|w| started + w);

    loop {
        let result = dnschk_core::check(&name, &cli.qtype, &options).await;
        let problems = match &result {
            Ok(report) => report.problems(expect.as_deref()),
            Err(Error::Walk(e)) => vec![format!("chain failed: {}", e.lines().next().unwrap_or(""))],
            // a bad name or record type; trying again will not help.
            Err(e) => {
                note!("error: {e}");
                process::exit(EXIT_USAGE);
            }
        };

        if let (false, Some(deadline)) = (problems.is_empty(), deadline) {
            let now = Instant::now();
            if now < deadline {
                note!(
                    "waiting ({}s): {}",
                    started.elapsed().as_secs(),
                    problems.join("; ")
                );
                sleep(WAIT_INTERVAL.min(deadline - now)).await;
                continue;
            }
        }

        let report = match result {
            Ok(report) => report,
            Err(e) => {
                if cli.json {
                    let mut doc = json::failure(&name, &cli.qtype, &e.to_string());
                    doc["problems"] = serde_json::json!(problems);
                    say!("{doc}");
                }
                note!("chain failed: {e}");
                process::exit(1);
            }
        };
        if cli.json {
            let mut doc = json::report(&report);
            doc["problems"] = serde_json::json!(problems);
            say!("{doc}");
        } else if cli.verbose {
            sayn!("{}", detail::report(&report));
        } else {
            sayn!("{}", brief::report(&report));
        }
        if strict && !problems.is_empty() {
            for p in &problems {
                note!("strict: {p}");
            }
            if wait.is_some() {
                note!("gave up after {}s", started.elapsed().as_secs());
            }
            process::exit(EXIT_INCONSISTENT);
        }
        return;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("dnschk").chain(args.iter().copied()))
    }

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn positionals_and_flags_in_any_order() {
        let c = parse(&["example.com"]).unwrap();
        assert_eq!(c.domain.as_deref(), Some("example.com"));
        assert_eq!(c.qtype, "A");
        assert!(!c.verbose && !c.parent_ns && !c.json && !c.strict);

        let c = parse(&["-vn", "example.com", "mx", "--json"]).unwrap();
        assert_eq!(c.qtype, "mx");
        assert!(c.verbose && c.parent_ns && c.json);
    }

    #[test]
    fn wait_takes_an_optional_value_with_equals() {
        assert_eq!(parse(&["example.com"]).unwrap().wait, None);
        // a bare --wait must not swallow the domain.
        let c = parse(&["--wait", "example.com"]).unwrap();
        assert_eq!((c.wait, c.domain.is_some()), (Some(300), true));
        assert_eq!(parse(&["--wait=60", "example.com"]).unwrap().wait, Some(60));
        assert!(parse(&["--wait=soon", "example.com"]).is_err());
    }

    #[test]
    fn expect_takes_either_form() {
        let spaced = parse(&["--expect", "192.0.2.7", "example.com"]).unwrap();
        let joined = parse(&["example.com", "--expect=192.0.2.7"]).unwrap();
        assert_eq!(spaced.expect.as_deref(), Some("192.0.2.7"));
        assert_eq!(joined.expect.as_deref(), Some("192.0.2.7"));
    }

    #[test]
    fn rejects_bad_input() {
        assert!(parse(&["--foo", "example.com"]).is_err());
        assert!(parse(&["example.com", "A", "extra"]).is_err());
        assert!(parse(&[]).is_err());
        assert!(parse(&["--update"]).unwrap().update);
        assert!(parse(&["--update", "example.com"]).is_err());
    }
}
