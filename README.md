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

    dnschk [-v] [-n] [--json] <domain> [type]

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

`--json` prints one JSON document to stdout instead of the text report.
`chain` holds the phase 1 queries without the referral and glue records,
`delegation` the parent and apex `NS` sets, `parent_check` the `-n`
results (`null` without `-n`), and `servers` the phase 2 responses. If
the chain walk fails, the document has an `error` field instead and the
exit code is 1.

Examples:

    dnschk example.com
    dnschk example.com NS
    dnschk example.com TXT
    dnschk --json example.com | jq '.servers[].answers[].data'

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
