# Robinhood Chain pool research

A fixed-block DEX snapshot exporter and a Rust engine for studying two- and three-hop arbitrage on Robinhood Chain. The exporter captures a reproducible pool graph. The engine follows changes to pool state and searches for profitable cycles.

| Directory | Contents |
| --- | --- |
| [`robinhood_snapshot/`](robinhood_snapshot/) | Python exporter for pool discovery, token metadata, and archive state reads |
| [`engine/`](engine/) | Rust graph mirror, protocol adapters, cycle search, and Yul executor |
| [`optimizer/`](optimizer/) | Dependency-free Rust library for sizing two- and three-hop cycles |
| [`tests/`](tests/) | Offline tests for discovery, pool adapters, topology, and interrupted captures |

## Run the offline checks

Use Python 3.10 or newer and a stable Rust toolchain.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover
python -m robinhood_snapshot.capture --self-test
cargo test --locked --manifest-path optimizer/Cargo.toml
```

The exporter self-test runs without an RPC or credentials. The [engine guide](engine/README.md) covers the Linux build and replay configuration.

## Capture a snapshot

Copy `.env.example` to `.env`. Set `ENVIO_API_TOKEN` and either `ROBINHOOD_RPC_URL` or `ALCHEMY_API_KEY`. The RPC must support historical state reads by block hash with `requireCanonical`.

```sh
cp .env.example .env
# Set credentials in .env before starting the capture.
python -m robinhood_snapshot.capture --block 80029213 --out snapshot-v3
```

The default block is 80,029,213 on chain 4663. The exporter checks its canonical hash, discovers pools from indexed events and registries, and writes `tokens.jsonl` and `pools.jsonl` with checksummed summaries. It can resume an interrupted capture with the same settings. `--strict` returns status 2 after writing both files when selected pools have incomplete adapter state.

### Use the snapshot as a graph

- Use `graph_tokens` for vertices and pool IDs for edges. The default graph keeps ETH and WETH separate and includes a wrapper edge. Multiple projections of a multiasset pool share one venue and its liquidity.
- Leaf pruning keeps parallel edges, bridges between cyclic components, and venues with unresolved topology. `--no-prune` retains all discovered candidates.
- Schema 3 records protocol-specific reserves, ticks, bins, fees, and coverage. Exact quantities use decimal strings. `quote.pool_state_supported` describes input coverage for the adapter. An executable route also depends on its caller, amounts, hooks, and transaction context.

An earlier schema 2 capture at the default block contained 53,547 tokens and 175,920 pools. Those counts describe the earlier discovery and pruning rules. Run a fresh capture to measure schema 3 coverage.

## Cycle sizing

The optimizer composes piecewise linear-fractional swap curves and compares each segment's endpoints and stationary point after fixed and proportional costs. Its tests cover constant-product pools, segmented curves, and limits on capital and execution. The result is a continuous estimate. Use integer quotes and transaction simulation for execution decisions.
