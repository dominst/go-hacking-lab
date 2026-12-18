# Ethical Hacking in Go

[![CI](https://github.com/dominst/go-hacking-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/dominst/go-hacking-lab/actions/workflows/ci.yml)

Learning ethical hacking by building real security tools in Go. Each stage has two sides: **attack** (build the tool) and **defend** (fix the target).

All scanning and testing is done against legal targets — either `scanme.nmap.org` or the local Docker lab in `target/`.

> **Scope:** a personal learning project. Every tool here is pointed only at
> the bundled Docker lab or at targets that explicitly permit scanning
> (`scanme.nmap.org`, networks you own). Do not run these against systems you
> are not authorised to test.

> **How to use this:** work through the stages in order. Each tool ships as a
> reference implementation you can read, run, and extend — tick the boxes in the
> learning plan below as you build and understand each one.

---

## Docker Lab (`target/`)

Each stage has its own Docker environment that grows in complexity:

| Stage               | Setup                                    | Simulates                       |
|---------------------|------------------------------------------|---------------------------------|
| 1 — Network Basics  | Single container, multiple open services | A misconfigured server          |
| 2 — Reconnaissance  | Multi-container Docker network           | A small subnet (like home WiFi) |
| 3 — Active Testing  | Web app with login, weak TLS             | A real web target               |
| 4 — Full Simulation | Router + web server + DB + admin panel   | A full internal network         |

```
# Start the lab for a given stage
docker compose -f target/stage1/docker-compose.yml up -d

# Stop it
docker compose -f target/stage1/docker-compose.yml down
```

---

## Tools

### `scanner/` — Port Scanner + Banner Grabber
Scans all 65535 ports concurrently and grabs service banners on open ports.

```
go run scanner/main.go localhost        # against local Docker target
go run scanner/main.go scanme.nmap.org  # against public legal target
go run scanner/main.go 192.168.1.1      # against your own router
```

### `discover/` — Host Discovery
Sweeps a subnet to find live hosts via TCP probe.

```
go run discover/main.go 192.168.1.0/24
```

### `fuzzer/` — Directory Fuzzer
Brute-forces paths on a web server using an embedded wordlist.

```
go run fuzzer/main.go http://localhost
```

### `headers/` — HTTP Header Analyzer
Audits a web server's response headers for missing security headers.

```
go run headers/main.go http://localhost
```

### `sprayer/` — SSH Password Sprayer
Tries a list of credentials against an SSH service.

```
go run sprayer/main.go localhost
```

### `tlsscan/` — TLS Certificate Scanner
Inspects a TLS certificate for expiry, hostname mismatch, self-signing, weak keys, and downgrade vulnerabilities.

```
go run tlsscan/main.go localhost
go run tlsscan/main.go example.com
```

---

## Learning Plan

### Stage 1 — Network Basics
- [ ] TCP port scanner — understand open/closed/filtered ports, TCP handshake
- [ ] Concurrent port scanner — goroutines, WaitGroups, scanning all 65535 ports fast
- [ ] Banner grabbing — read service responses to identify software and versions
- [ ] **Target** — single Docker container with intentionally exposed services

> Defend: close unnecessary ports, disable version banners, use a firewall

### Stage 2 — Reconnaissance
- [ ] Network host discovery — TCP probe sweep to find live hosts on a subnet
- [ ] HTTP header analyzer — detect missing security headers, server info leaks
- [ ] Directory fuzzer — find hidden paths on web servers (like `gobuster`)
- [ ] DNS enumerator — subdomain brute-force using Go's `net` package
- [ ] **Target** — multi-container Docker network simulating a subnet (e.g. `172.28.0.0/24`)

> Defend: add security headers, remove server version headers, restrict directory listing, segment the network

### Stage 3 — Active Testing
- [ ] Password sprayer — SSH brute-force using credentials leaked via directory listing
- [ ] TLS certificate scanner — find expired/misconfigured certs, downgrade vulnerabilities
- [ ] Basic reverse shell — understand how C2 (command & control) works
- [ ] **Target** — web app with login form, weak credentials, misconfigured TLS

> Defend: enforce rate limiting, use strong auth, keep certs valid and properly configured

### Stage 4 — Putting It Together
- [ ] Plugin-based tool framework — combine all tools under one CLI
- [ ] Report generator — output findings as JSON or HTML
- [ ] **Target** — full simulated network: router, web server, DB, exposed admin panel

---

## Key Concepts

| Concept                             | Where        |
|-------------------------------------|--------------|
| TCP handshake (SYN/SYN-ACK/RST)     | `scanner/`   |
| Port states: open, closed, filtered | `scanner/`   |
| Banner grabbing                     | `scanner/`   |
| Goroutines, WaitGroups, semaphores  | `scanner/`   |
| CIDR range parsing                  | `discover/`  |
| HTTP security headers               | `headers/`   |
| Directory enumeration               | `fuzzer/`    |
| Embedded files (`//go:embed`)       | `fuzzer/`    |
| SSH authentication                  | `sprayer/`   |
| TLS certificate inspection          | `tlsscan/`   |
| TLS downgrade detection             | `tlsscan/`   |

---

## Practice Targets (Legal)
- `target/` — local Docker lab, intentionally vulnerable, safe to attack
- `scanme.nmap.org` — provided by the Nmap project for legal scanning
- Your own home network (`192.168.1.0/24`) — devices you own
- HackTheBox — CTF machines
- TryHackMe — guided labs
- PicoCTF — beginner-friendly CTF challenges

---

## Development

```
go build ./...        # build every tool
go test ./...         # run the unit tests
go vet ./...          # static checks
```

CI (GitHub Actions) runs `gofmt`, `go vet`, `go build`, and `go test -race` on
every push and pull request.

## License

[MIT](LICENSE)