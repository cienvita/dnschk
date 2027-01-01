# dnschk-core

[![stability: experimental](https://img.shields.io/badge/stability-experimental-orange)](https://github.com/cienvita/.github/blob/main/STABILITY.md)
[![crates.io](https://img.shields.io/crates/v/dnschk-core.svg)](https://crates.io/crates/dnschk-core)
[![docs.rs](https://img.shields.io/docsrs/dnschk-core)](https://docs.rs/dnschk-core)
[![license](https://img.shields.io/crates/l/dnschk-core.svg)](#license)

> **Experimental.** This library is an experiment, although the `dnschk`
> command built on it is alpha. Do not rely on it in production or for any
> other work that matters: its API can change in incompatible ways at any
> time. See the [stability stages](https://github.com/cienvita/.github/blob/main/STABILITY.md).

The library behind [`dnschk`](https://github.com/cienvita/dnschk): check a
DNS record on every authoritative server.

`check` walks the delegation chain from a root server to the
authoritative servers of a name, then asks each of them for the record.
Every query goes straight to a root, TLD or authoritative server, so no
resolver cache is read or filled. Use it to verify a record right after
changing it, for example before continuing a deployment.

    cargo add dnschk-core

[Documentation on docs.rs](https://docs.rs/dnschk-core).

```rust
use dnschk_core::{Options, check};

let report = check("example.com", "A", &Options::default()).await?;
for server in &report.servers {
    println!("{}: {:?}", server.server, server.data());
}
// empty when every authoritative server answered with the same records,
// 192.0.2.7 among them
let problems = report.problems(Some("192.0.2.7"));
```

`check` needs a Tokio runtime. A runnable version is in
[`examples/check.rs`](https://github.com/cienvita/dnschk/blob/main/dnschk-core/examples/check.rs);
from a clone of the repository:

    cargo run -p dnschk-core --example check -- example.com A

## What the report holds

- `hops`: the walk from a root server, one entry per query.
- `delegation`: the NS set the parent zone delegates to and the NS set
  the zone publishes, with `matches()`.
- `parent_check`: with `Options::parent_ns`, what every parent-zone
  server said about the delegation.
- `servers`: each authoritative server and the records it returned.
- `problems(expect)`: the reasons the result is not consistent; empty
  if it is.

All names, record types and record data are plain strings.

## Limits

- Not a resolver. Every call starts again at a root server; do not use
  it for regular lookups.
- UDP and IPv4 only. A truncated answer is not retried over TCP.
- The API is at 0.1 and will change.

## Built with AI

This crate is written with [Claude Code](https://claude.com/claude-code),
using the Claude Opus and Claude Fable models, under the direction of a
human maintainer. It has unit tests and is built and tested on Linux,
macOS and Windows for every `dnschk` release. It has not had an
independent code review or a security audit. More in the
[project README](https://github.com/cienvita/dnschk#built-with-ai).

## License

Dual-licensed under either of MIT or Apache-2.0, at your option.
