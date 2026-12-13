# APEX Architecture
Recon (crt.sh, hackertarget, DNS, probing, fingerprinting) -> TargetContext -> check modules (plugin registry, run in parallel up to `--concurrency`, deterministic order; optional custom JSON rules join as one extra check) -> findings -> attack-chain correlator -> PoC/report generators (terminal, versioned JSON, interactive standalone HTML, SARIF) -> deterministic or AI planner.
Option defaults may come from an explicit `--config` TOML file; CLI options override it, and secrets/authorization are never read from config.
Zero dependencies: Python 3.10+ standard library only.
