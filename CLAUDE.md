# Claude Code Context

## What this repo is

A hands-on ethical hacking learning project. We build real security tools in Go and test them against an intentionally vulnerable local Docker lab.

## Rules

- Only scan/attack legal targets: the local Docker lab or networks/devices you own.
- Never point tools at targets you don't have permission to test.

## Project structure

- `scanner/` — Go tools (one directory per tool)
- `target/stage1/` — Docker lab for Stage 1 (single misconfigured host)
- Future stages will add `target/stage2/`, etc.

## Docker lab

```
docker compose -f target/stage1/docker-compose.yml up -d --build
docker compose -f target/stage1/docker-compose.yml down
docker compose -f target/stage1/docker-compose.yml down -v   # wipe DB volume
```

Target host is always `localhost`. See `target/stage1/README.md` for services, ports, and misconfigurations.

## Go

```
go run scanner/main.go <host>
```

Standard Go modules, no external dependencies yet. Run tools from the repo root.

## Learning plan

See `README.md`. Each stage covers attack (build a Go tool) and defend (harden the Docker target).