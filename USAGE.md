# goPorts Usage Guide

`goPorts` provides a simple, coherent CLI for discovering and analyzing listening network sockets on Linux systems.

## CLI Flags and Syntax

```text
goPorts [flags] [port|process]
```

### Positional Arguments

The first non-flag argument is automatically interpreted as either a **port number** or a **process name**:

- If the argument is an integer between 1 and 65535, it filters by **port**.
- Otherwise, it filters by **process name** (case-insensitive matching).

### Flags

| Flag | Description |
| --- | --- |
| `--tcp` | Filter TCP listening sockets only |
| `--udp` | Filter UDP listening sockets only |
| `--local` | Filter listeners bound only to localhost / loopback interfaces |
| `--external` | Filter listeners bound to non-loopback interfaces (`0.0.0.0`, `::`, specific IP) |
| `--json` | Output structured JSON array |
| `--help` | Show CLI usage and help message |

---

## Examples

### 1. Default Listing

```bash
goPorts
```

Example Output:
```text
NETWORK LISTENERS
────────────────────────────────────────────────────────
PORT    PROTO   BIND ADDRESS       PROCESS          PID     
22      TCP     0.0.0.0:*          sshd             812     
631     TCP     127.0.0.1:*        cupsd            1042    
3000    TCP     127.0.0.1:*        node             18342   
5353    UDP     0.0.0.0:*          avahi-daemon     731     

EXPOSURE
───────────────────────────────────────────────

⚠ 22    sshd
     Listening on all interfaces

✓ 631   cupsd
     Localhost only

✓ 3000  node
     Localhost only

⚠ 5353  avahi-daemon
     Listening on all interfaces
```

### 2. Filter by Port

```bash
goPorts 3000
```

### 3. Filter by Process Name

```bash
goPorts node
```

### 4. Filter Non-Loopback (External) Listeners

```bash
goPorts --external
```

### 5. Structured JSON Output

```bash
goPorts --external --json
```

JSON Schema Output Example:
```json
[
  {
    "port": 22,
    "protocol": "TCP",
    "address": "0.0.0.0",
    "process": "sshd",
    "pid": 812,
    "user": "root",
    "state": "LISTEN",
    "inode": 18420,
    "exposure": "ALL INTERFACES",
    "exposure_desc": "Listening on all interfaces"
  }
]
```

### Environment Variables

- `NO_COLOR=1`: Disables ANSI color formatting in standard terminal output.
