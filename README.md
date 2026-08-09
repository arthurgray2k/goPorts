# goPorts

`goPorts` is a lightweight, zero-dependency Linux command-line utility written in Go to inspect network listeners, identify their owning processes, and analyze their network exposure boundaries.

## Primary Purpose

`goPorts` answers the fundamental security question:

> "What network services are listening on my Linux machine, which process owns them, and is each service listening only locally or exposed on network interfaces?"

It is **not** a replacement for `ss` or `lsof`, nor is it a network scanner. It is a fast, read-only inspection tool that accesses Linux kernel pseudo-files directly.

## Features

- **Network Listener Discovery**: Enumerate TCP and UDP listening sockets without invoking external shell commands.
- **Process & Owner Mapping**: Maps socket inodes to owning process names, PIDs, and system user names via `/proc`.
- **Exposure Analysis**: Classifies socket bind addresses cleanly:
  - `✓ LOCAL ONLY`: Bound to loopback interfaces (`127.0.0.1`, `::1`, `127.0.0.0/8`).
  - `⚠ ALL INTERFACES`: Bound to unspecified addresses (`0.0.0.0`, `::`).
  - `⚠ SPECIFIC INTERFACE`: Bound to a specific non-loopback network address.
- **Graceful Unprivileged Mode**: Runs as any user without `sudo`. Unaccessible root process metadata is safely reported as `unavailable` (`permission denied`).
- **Structured JSON Output**: Supports `--json` mode for scripting and programmatic ingestion.
- **Zero Third-Party Dependencies**: Uses only the standard Go library.

## Installation & Build

Requires Go 1.22+.

```bash
git clone git@github.com:arthurgray2k/goPorts.git
cd goPorts
go build -o goPorts ./cmd/goPorts
```

## Quick Start

```bash
# List all network listeners
./goPorts

# Inspect a specific port
./goPorts 3000

# Inspect by process name
./goPorts sshd

# Show only listeners bound to non-loopback interfaces
./goPorts --external

# Output structured JSON
./goPorts --external --json
```

## License

Subject to the terms of the Mozilla Public License, v. 2.0. Copyright (c) 2026 Arthur Gray. See [LICENSE](LICENSE) for details.
