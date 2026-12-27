# dnschk

Resolves a domain by walking the DNS delegation chain from a root
server to the authoritative servers, then queries each authoritative
server for the requested record type.

Goes directly to root, TLD, and authoritative servers picked from
the previous referral, so no resolver cache sits between you and the
authoritative answer. Useful for verifying a record right after
changing it.

## Install

Linux and macOS, to `~/.local/bin`:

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

## How it works

Phase 1 walks the delegation chain. One query per hop: pick a root
at random, query for `NS <domain>`, follow the referral by picking a
nameserver at random from the response, repeat until a server returns
the apex `NS` RRset. On timeout, fail over to the next candidate at
that hop.

Phase 2 queries each authoritative server (from the apex `NS` set)
for the requested type, sequentially. If the parent's delegation `NS`
set differs from the apex `NS` set, the difference is printed.

## License

Dual-licensed under either of MIT or Apache-2.0, at your option.

## Built with Claude

Written with [Claude Code](https://claude.com/claude-code), using the
Claude Opus and Claude Fable models.
