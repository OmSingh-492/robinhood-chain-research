# Graph and cycle search

The engine mirrors pool state from a Nitro-compatible node, applies block updates to the graph, and searches two- and three-hop cycles. It uses native quote adapters when it can model the pool's behavior and an embedded EVM for other supported quote paths.

## Build

Use Linux and a recent stable Rust toolchain.

```sh
cargo check --locked --manifest-path engine/Cargo.toml --bins
cargo run --locked --release --manifest-path engine/Cargo.toml --bin graph -- --help
```

## Replay

Set `NODE_URL` to a Nitro archive with the historical RPC and trace methods used by the engine. `REPLAY=parent:last[:pace_ms]` selects the parent block, final block, and optional replay interval. `M2=1` enables cycle search. State and logs go under `ROBINHOOD_ENGINE_DIR`, which defaults to `.robinhood-engine` in the working directory.

| Setting | Purpose |
| --- | --- |
| `NODE_URL` | Nitro HTTP RPC. Defaults to `http://localhost:8547` |
| `HEADS_URL` | WebSocket head notifications. Defaults to `ws://localhost:8548` |
| `FEED_URL` | Local Nitro feed relay. Defaults to `ws://localhost:9642` |
| `CENSUS_PREFIX` | Prefix for the `.cidx` and `.cdat` files used by the `census` binary |

`src/graph.rs` stores the pool graph and state mirror. `src/quote.rs`, `src/native.rs`, and `ports/` implement quote models. `src/search.rs` ranks candidate cycles, prunes with upper bounds, and solves for trade size.

## Executor

`contract/src/Executor.yul` implements swap callbacks, route execution, and minimum-profit checks. Its constructor takes the deploying account as the first of nine caller words. The executor uses that first word as the settlement recipient.

`contract/Executor.hex` contains the runtime body used by simulation. `contract/Executor.init.hex` contains the constructor and runtime. Both were built with solc 0.8.30, Cancun EVM settings, and one million optimizer runs.

The planner reads `EXECUTOR` and `EXECUTOR_OWNER` from the environment. It uses synthetic addresses when those settings are absent. The sender reads optional wallet key files from `WALLET_KEY_DIR` and the submission endpoint from `SEQUENCER_URL`. The default simulation mode works without signing keys.
