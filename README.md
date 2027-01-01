# dnschk

[![stability: alpha](https://img.shields.io/badge/stability-alpha-yellow)](https://github.com/cienvita/.github/blob/main/STABILITY.md)
[![crates.io](https://img.shields.io/crates/v/dnschk.svg)](https://crates.io/crates/dnschk)
[![release](https://img.shields.io/github/v/release/cienvita/dnschk)](https://github.com/cienvita/dnschk/releases/latest)
[![ci](https://github.com/cienvita/dnschk/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/cienvita/dnschk/actions/workflows/ci.yml)
[![dnschk-core docs](https://img.shields.io/docsrs/dnschk-core?label=dnschk-core%20docs)](https://docs.rs/dnschk-core)
[![license](https://img.shields.io/crates/l/dnschk.svg)](#license)

> **Alpha.** We use `dnschk` regularly and it is tested, but its options
> and output can still change between releases. Pin a version if you
> depend on it. See the [stability stages](https://github.com/cienvita/.github/blob/main/STABILITY.md).

Resolves a domain by walking the DNS delegation chain from a root
server to the authoritative servers, then queries each authoritative
server for the requested record type.

Goes directly to root, TLD, and authoritative servers picked from
the previous referral, so no resolver cache sits between you and the
authoritative answer. Useful for verifying a record right after
changing it.

## Install

With a Rust toolchain, from [crates.io](https://crates.io/crates/dnschk):

    cargo install dnschk

Without Rust, a prebuilt binary for Linux and macOS, to `~/.local/bin`:

    curl -fsSL https://raw.githubusercontent.com/cienvita/dnschk/main/install.sh | sh

Windows, to `%LOCALAPPDATA%\Programs\dnschk`, which is added to the
user `PATH`:

    irm https://raw.githubusercontent.com/cienvita/dnschk/main/install.ps1 | iex

Set `DNSCHK_INSTALL_DIR` to install somewhere else. Binaries are also on
the [releases page](https://github.com/cienvita/dnschk/releases).

To replace the binary with the latest release:

    dnschk --update

## Usage

    dnschk [-v] [-n] [--json] [--strict] [--expect VALUE] [--wait[=SECS]] <domain> [type]

Options can go before or after the domain; `dnschk --help` lists them.

`type` defaults to `A`. Other types: `AAAA`, `NS`, `MX`, `TXT`,
`CNAME`, `SOA`, `PTR`, `SRV`, `CAA`. `ANY` is accepted but most
servers refuse it (RFC 8482).

`-n` also queries every parent-zone server (e.g. all `.com` servers)
for the `NS` delegation and checks that they agree. Useful right after
changing nameservers at the registrar.

The default report is short: the servers the walk went through, then
each authoritative server with the records it returned, and whether
they agree.

    $ dnschk example.com
    example.com A
    via g.root-servers.net -> g.gtld-servers.net -> hera.ns.cloudflare.com

    elliott.ns.cloudflare.com
      104.20.23.154
      172.66.147.243
    hera.ns.cloudflare.com
      104.20.23.154
      172.66.147.243

    2 of 2 servers answered, all agree

`-v` prints every response in full instead (referral lists, glue
records, TTLs, server addresses, response codes) and logs each server
attempt to stderr.

`--strict` makes the result usable in a script: the exit code is 3
unless every authoritative server answers and all of them return the
same records. It also fails if the parent's `NS` set differs from the
apex `NS` set or, with `-n`, if the parent-zone servers disagree. Each
failed check is named on stderr.

`--expect=VALUE` also requires every server to return `VALUE` (the
record data as the report prints it, e.g. `--expect 192.0.2.7` or
`--expect '10 mail.example.com'`). Servers that all still serve the old
value agree with each other, so use this to check for a new one.

`--wait` repeats the whole check every 5 seconds until the `--strict`
checks pass, for up to 300 seconds; `--wait=SECS` sets the limit (the
`=` is required). It
prints the reason for each retry on stderr and the report of the last
attempt on stdout. `--expect` and `--wait` both imply `--strict`.

    dnschk --wait=600 --expect 192.0.2.7 example.com && ./deploy.sh

Exit codes: 0 success, 1 the chain walk failed, 2 bad usage, 3 a
`--strict` check failed (after the time limit, with `--wait`).

`--json` prints one JSON document to stdout instead of the text report.
`chain` holds the phase 1 queries without the referral and glue records,
`delegation` the parent and apex `NS` sets, `parent_check` the `-n`
results (`null` without `-n`), `servers` the phase 2 responses, and
`problems` the failed `--strict` checks (empty when all pass; listed
with or without `--strict`). If
the chain walk fails, the document has an `error` field in place of the
results, `problems` holds the failure, and the exit code is 1. So
`.problems == []` means a clean result in every case.

Examples:

    dnschk example.com
    dnschk example.com NS
    dnschk example.com TXT
    dnschk --json example.com | jq '.servers[].answers[].data'
    dnschk --json example.com | jq -e '.problems == []'

## Why it avoids resolvers

Checking a change through a resolver can make the wait longer. Ask a
resolver such as 1.1.1.1 for a name before the record exists and it
caches the "no such name" answer (negative caching), usually for the
zone's `SOA` minimum, which can be minutes to hours. Ask too early for
a changed record and it caches the old value for that record's TTL.
The stale answer is then served to everyone who uses that resolver.

`dnschk` only talks to root, TLD and authoritative servers, and none of
them cache anything on your behalf. Checking early and often leaves no
trace in any cache.

When `dnschk` passes, the source is correct. Resolvers can still hold
older answers, and `dnschk` cannot flush them:

- A changed record: resolvers that looked it up before the change keep
  the old value until its TTL runs out.
- A new name: fine, unless something else (a monitoring probe, a
  certificate client, a browser) asked for it before the record
  existed.
- A nameserver move: resolvers also cache the old delegation, often
  for up to two days for `.com`, and keep asking the old servers.

So what is still wrong downstream after a pass is a cache that will
expire on its own.

### Not for regular lookups

`dnschk` is a verification tool, not a resolver. Caching is what lets
DNS serve the whole internet: resolvers answer most queries from cache,
and the root and TLD servers are shared infrastructure sized for that.
Every `dnschk` run starts again at a root server and makes five or more
queries where a resolver would make none or one.

Run it around a change: before, to see the current state, and after,
until it passes. For everyday lookups use `dig`, `host` or the system
resolver, and do not put `dnschk` in an application's lookup path or a
monitoring loop that runs all day. `--wait` repeats the whole walk
every 5 seconds, which is fine for the minutes after a change and not
meant for hours.

## How it works

Phase 1 walks the delegation chain. One query per hop: pick a root
at random, query for `NS <domain>`, follow the referral by picking a
nameserver at random from the response, repeat until a server returns
the apex `NS` RRset. On timeout, fail over to the next candidate at
that hop.

Phase 2 queries each authoritative server (from the apex `NS` set)
for the requested type, sequentially. If the parent's delegation `NS`
set differs from the apex `NS` set, the difference is printed.

## Library

The checks are also available to Rust programs as the
[`dnschk-core`](https://crates.io/crates/dnschk-core) crate
([documentation](https://docs.rs/dnschk-core)):

    cargo add dnschk-core

    let report = dnschk_core::check("example.com", "A", &Default::default()).await?;
    let problems = report.problems(Some("192.0.2.7"));

`problems` is empty when every authoritative server answered with the
same records, the expected value among them. The report also holds the
walk, the delegation and each server's records as plain strings.

The crate lives in [`dnschk-core/`](dnschk-core) in this repository and
the `dnschk` command is built on it. It has its own version and its own
release tags (`core-v0.1.1`), separate from the command's (`v0.7.0`).
The API is at 0.1 and will change.

## Compared to dig

`dnschk` does one job: checking that a DNS change has reached every
authoritative server. For general DNS debugging, `dig` is the better
tool.

What `dnschk` adds:

- One command instead of several. With `dig` you run `dig +trace` to
  find the nameservers, then `dig @ns1 ...`, `dig @ns2 ...` for each
  one, and compare the answers by eye. `dnschk` walks the chain, asks
  every authoritative server and says whether they agree.
- A parent-zone check. `-n` asks every server of the parent zone (all
  13 `.com` servers, say) for the delegation and compares them.
  `dig +nssearch` is the nearest built-in, but it fetches the `SOA`
  from the zone's own nameservers.
- A verdict for scripts. `--strict`, `--expect` and `--wait` set the
  exit code and can block until a record is live everywhere. `dig`
  exits 0 for any reply it gets, `NXDOMAIN` included, so a script has
  to parse its text.
- JSON output with a `problems` field.
- One static binary, also on Windows, where `dig` is not installed by
  default.

What `dig` does that `dnschk` does not:

- TCP and IPv6. `dnschk` queries over UDP and IPv4 only and does not
  retry a truncated answer over TCP, so a large `TXT` or `DNSKEY`
  answer may be incomplete.
- DNSSEC (`+dnssec`, `+cd`).
- Queries to any server with any option: a public resolver to see what
  is cached, EDNS options, reverse lookups with `-x`. `dnschk` only
  talks to root, TLD and authoritative servers.

## Why this is open source

An AI agent can do this check without `dnschk`: it can query each
server in turn with `dig`, or write a script for it. A shared tool is
still worth having:

- **It saves the work.** One command and a short report cost an agent
  far fewer tokens, and a person far less time, than working out the
  delegation chain again for every check.
- **It is tested.** A script written on the spot has no tests. This
  has a test suite that runs on Linux, macOS and Windows, is compared
  with real servers every week, and a bug found by one user is fixed
  for all of them.
- **It grows by contribution.** Most changes here are written by AI
  agents directed by people. Someone who contributes gives their
  experience and judgement, and also the cost of the AI work that went
  into the change. A project built that way is still a community
  effort.
- **It stays free.** The licence (MIT or Apache-2.0) lets anyone use,
  change and redistribute every released version, for any purpose, for
  good: those versions can always be forked. Beyond what the licence
  guarantees, we promise to keep `dnschk` free and open source under
  the same licence in every future version.

[Cienvita](https://github.com/cienvita) supports the project, for two
reasons we would rather state plainly: to give something back to the
open source software we build on, and to make the company known.

## Contributing

Issues and pull requests are welcome, and so is code written with an
AI coding agent: this project was built that way (see
[Built with AI](#built-with-ai)).

The [open issues](https://github.com/cienvita/dnschk/issues) list what
is planned. Before you start on one, comment on it and ask to be
assigned, so that two people do not do the same work. For a new
feature that has no issue yet, either open an issue or start a pull
request.

Choosing a model:

- Use the most capable model you have for changes to the walk, the
  sockets or the public API of `dnschk-core` (this project used Claude
  Opus and Claude Fable). DNS has many corner cases, and a wrong
  verdict from `--strict` is worse than no verdict.
- A smaller, faster model is fine for documentation, tests and help
  text.
- Have the agent read the code it changes and the relevant RFC or
  library source before it writes. Do not accept a claim about how
  DNS or a dependency behaves that it has not checked.

Verifying a change, whoever wrote it:

- `cargo test --workspace` and `cargo clippy --workspace --all-targets`
  must pass; CI runs both on Linux, macOS and Windows for every pull
  request. These tests must not use the network: the walk is tested
  against DNS servers on loopback, in `dnschk-core/src/mock.rs`. Add a
  case there for a change to the walk or the checks.
- A few tests query the real servers: those in
  `dnschk-core/tests/live.rs`, and one in `mock.rs` that compares what
  the mock servers send with what real servers send, so the mocks cannot
  drift from reality. They are skipped by default; run them with
  `cargo test -p dnschk-core -- --ignored`. CI runs them weekly and for
  pushes to `main`. Keep them few.
- Run the command against real domains: an apex (`example.com`), a
  name that is not an apex (`www.github.com`), one that does not exist,
  and `-n`. Check the exit code as well as the output.
- If the output changed, check all three forms (`dnschk`, `-v`,
  `--json | jq .`) and update `--help` and this README, which describe
  the JSON fields by hand.
- If `dnschk-core` or its dependencies changed, build a new, empty
  project that depends on it. The repository's lock file can hide a
  failure that users with fresh dependencies will hit.
- Pipe the output into a reader that exits early
  (`dnschk -v example.com | head -1`); it must not panic.
- Keep tests and experiments polite to the root and TLD servers: a few
  runs, not a loop.

In the pull request, say what you ran and what you could not check,
for example a platform you do not have. Sockets behave differently on
Windows and macOS, and the release workflow is the only place every
platform is built and tested. You are responsible for the change you
submit, however it was written.

## License

Dual-licensed under either of MIT or Apache-2.0, at your option.

## Built with AI

`dnschk` is written with [Claude Code](https://claude.com/claude-code),
using the Claude Opus and Claude Fable models: the code, the tests and
this documentation. A human maintainer decides what gets built and
makes the design decisions.

What backs it:

- Unit tests for the verdict logic, the reports, the argument parsing
  and the sockets.
- Tests of the whole check against mock root, TLD and authoritative
  servers on loopback: referrals with and without addresses, aliases,
  missing names, servers that do not reply, refuse or disagree. None
  of these use the network.
- CI builds, tests and lints every push and pull request on Linux,
  macOS and Windows.
- A few tests against the real servers, and a comparison of what the
  mock servers send with what real servers send, run weekly, on every
  push to `main` and before a release, so the mocks cannot drift from
  reality.
- Every release is built and tested on Linux (x86_64 and ARM64), macOS
  (x86_64 and ARM64) and Windows (x86_64).

What it has not had: an independent code review or a security audit.
It is a young project. For a result that matters, confirm it with a
second tool such as `dig`.
