# `slimmcp-proxy` CLI (`v1.0.5`)

[![CI](https://github.com/apexhive-hq/slimmcp-proxy/actions/workflows/ci.yml/badge.svg)](https://github.com/apexhive-hq/slimmcp-proxy/actions/workflows/ci.yml)

> Stop AI agents from burning context tokens loading dozens of unused MCP tool schemas. `slimmcp-proxy` exposes 3 lightweight meta-tools for BM25 discovery, lazy schema lookup, secret redaction, and RBAC across `stdio` and remote Streamable-HTTP / SSE upstream MCP servers (`Node.js >= 22.13.0`, Node 22/24 LTS).
>
> Benchmark (60 tools): `97.86%` initial `tools/list` schema reduction (`60,185 -> 1,286` bytes / `15,047 -> 322` tokens) and `95.10%` net 1-turn savings (`~15,047 -> ~737` tokens).

---

## Quickstart (`Node.js >= 22.13.0`)

### Instant Run via npm (`npx`)

Works from any directory with zero ENOENT errors using `--demo` or `status`, or pass your own `./mcp-servers.json`:

```bash
npx -y slimmcp-proxy --help
npx -y slimmcp-proxy status
npx -y slimmcp-proxy benchmark --demo
npx -y slimmcp-proxy serve --demo
npx -y slimmcp-proxy serve --config ./mcp-servers.json
```

### Build & Run Out-of-the-Box from Source

`slimmcp.config.example.json` connects 3 built-in `stdio` demo MCP servers (`60` tools total via `demo-upstream`) so `serve` and `benchmark` run immediately with no placeholder paths:

```bash
git clone https://github.com/apexhive-hq/slimmcp-proxy.git
cd slimmcp-proxy/cli
pnpm install --ignore-scripts
pnpm run build

# Serve immediately with the runnable 3-server example config & RBAC policy
node dist/src/cli.js serve --config slimmcp.config.example.json --policy slimmcp.policy.example.json

# Measure initial & 1-turn context savings on the 60-tool stdio fixture (does not write telemetry)
pnpm run benchmark

# Inspect cumulative SQLite telemetry recorded by `serve` sessions
node dist/src/cli.js stats --json
```

---

License: [MIT](LICENSE) · Security: [SECURITY.md](https://github.com/apexhive-hq/slimmcp-proxy/blob/main/SECURITY.md) · Support: `apexhive.hq@proton.me`.
