# Ethical Hacking in Go

Learning ethical hacking by building real security tools in Go. Each stage has two sides: **attack** (build the tool) and **defend** (fix the target).

All scanning and testing is done against legal targets — either `scanme.nmap.org` or the local Docker lab in `target/`.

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

### `scanner/` — Port Scanner
Scans a host for open TCP ports. Checks a list of common ports and reports which ones have a service listening.

```
go run scanner/main.go localhost        # against local Docker target
go run scanner/main.go scanme.nmap.org  # against public legal target
go run scanner/main.go 192.168.1.1      # against your own router
```

---

## Learning Plan

### Stage 1 — Network Basics (current)
- [ ] TCP port scanner — understand open/closed/filtered ports, TCP handshake
- [ ] Concurrent port scanner — goroutines, WaitGroups, scanning all 65535 ports fast
- [ ] Banner grabbing — read service responses to identify software and versions
- [ ] **Target** — single Docker container with intentionally exposed services

> Defend: close unnecessary ports, disable version banners, use a firewall

### Stage 2 — Reconnaissance
- [ ] Network host discovery — ARP/ICMP sweep to find live hosts on a subnet
- [ ] Per-host scanner — combine host discovery + port scanner into a network mapper
- [ ] HTTP header analyzer — detect missing security headers, server info leaks
- [ ] Directory fuzzer — find hidden paths on web servers (like `gobuster`)
- [ ] DNS enumerator — subdomain brute-force using Go's `net` package
- [ ] **Target** — multi-container Docker network simulating a subnet (e.g. `172.28.0.0/24`)

> Defend: add security headers, remove server version headers, restrict directory listing, segment the network

### Stage 3 — Active Testing
- [ ] Password sprayer — HTTP form brute-force with rate limiting awareness
- [ ] TLS certificate scanner — find expired/misconfigured certs
- [ ] Basic reverse shell — understand how C2 (command & control) works
- [ ] **Target** — web app with login form, weak credentials, misconfigured TLS

> Defend: enforce rate limiting, use strong auth, keep certs valid and properly configured

### Stage 4 — Putting It Together
- [ ] Plugin-based tool framework — combine all tools under one CLI
- [ ] Report generator — output findings as JSON or HTML
- [ ] **Target** — full simulated network: router, web server, DB, exposed admin panel

---

## Key Concepts Learned

| Concept                             | Where      |
|-------------------------------------|------------|
| TCP handshake (SYN/SYN-ACK/RST)     | `scanner/` |
| Port states: open, closed, filtered | `scanner/` |
| `net.DialTimeout`                   | `scanner/` |

---

## Practice Targets (Legal)
- `target/` — local Docker lab, intentionally vulnerable, safe to attack
- `scanme.nmap.org` — provided by the Nmap project for legal scanning
- Your own home network (`192.168.1.0/24`) — devices you own
- HackTheBox — CTF machines
- TryHackMe — guided labs
- PicoCTF — beginner-friendly CTF challenges