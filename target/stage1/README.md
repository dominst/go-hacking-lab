# Stage 1 Target — Network Basics

A single-host simulation with three intentionally misconfigured services.

## Start / Stop

```bash
# Vulnerable (attack mode)
docker compose -f target/stage1/docker-compose.yml up -d --build
docker compose -f target/stage1/docker-compose.yml down

# Hardened (defend mode)
docker compose -f target/stage1/docker-compose.hardened.yml up -d --build
docker compose -f target/stage1/docker-compose.hardened.yml down

# Wipe DB volume (reset to initial state)
docker compose -f target/stage1/docker-compose.yml down -v
```

Target host: `localhost`

---

## Services & Misconfigurations

### SSH — port 22
| Misconfiguration              | Why it's dangerous                             |
|-------------------------------|------------------------------------------------|
| Root login enabled            | Attacker can gain full system control directly |
| Password auth enabled         | Susceptible to brute-force                     |
| Weak password (`password123`) | Trivially guessable                            |
| Banner reveals OS             | Gives attacker info for targeted exploits      |

**How to fix:** disable root login, require key-based auth, use `fail2ban`

---

### HTTP — port 80
| Misconfiguration    | Why it's dangerous                                       |
|---------------------|----------------------------------------------------------|
| `server_tokens on`  | `Server: nginx/1.18.x` header reveals exact version      |
| `autoindex on`      | Directory listing exposes all files, including `secret/` |
| No security headers | Missing CSP, X-Frame-Options, etc.                       |

**How to fix:** `server_tokens off`, disable autoindex, add security headers

---

### MySQL — port 3306
| Misconfiguration                            | Why it's dangerous                                 |
|---------------------------------------------|----------------------------------------------------|
| Port exposed to network                     | DB should never be directly reachable from outside |
| Weak root password (`root`)                 | Trivially guessable                                |
| Weak app credentials (`admin` / `admin123`) | Same                                               |
| Plaintext passwords in DB                   | Full credential dump if DB is compromised          |

**How to fix:** bind to `127.0.0.1` only, use strong passwords, hash passwords with bcrypt

---

## Attack Checklist (Stage 1 Tools)

- [ ] Run the port scanner → find all three open ports
- [ ] Run banner grabber → reveal nginx version and SSH banner
- [ ] Browse `http://localhost/secret/` → find exposed credentials via directory listing
- [ ] (Later) Brute-force SSH with the credentials found in `notes.txt`