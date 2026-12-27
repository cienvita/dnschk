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

    dnschk [-v] [-n] <domain> [type]

`type` defaults to `A`. Other types: `AAAA`, `NS`, `MX`, `TXT`,
`CNAME`, `SOA`, `PTR`, `SRV`, `CAA`. `ANY` is accepted but most
servers refuse it (RFC 8482).

`-n` also queries every parent-zone server (e.g. all `.com` servers)
for the `NS` delegation and checks that they agree. Useful right after
changing nameservers at the registrar. `-v` logs each server attempt to
stderr.

Examples:

    dnschk example.com
    dnschk example.com NS
    dnschk example.com TXT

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
