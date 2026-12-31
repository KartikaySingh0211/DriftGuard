# DriftGuard System Architecture

## High-Level Diagram

```text
                        +-----------------------------------+
                        |       Next.js Control UI          |
                        |  Splits | Diffs | Drift | Gates   |
                        +-----------------+-----------------+
                                          ^
                                          | REST / SSE
                        +-----------------v-----------------+
                        |      NestJS Control Plane         |
                        |  Ingest | Correlator | Gate FSM   |
                        +---+-------------------+-----------+
                            |                   |
           Persist/Query    |                   | Policy / Rollback
                            v                   v
                    +-------+-------+   +---------+---------+
                    |  PostgreSQL   |   |  Migration Proxy  |
                    | Traces/Drift/ |   | (Tee + Guardrail) |
                    +-------+-------+   +----+---------+----+
                            ^                |         |
       Mutation events      |       Baseline |         | Shadow / Canary
     (row fingerprint)      |       (sync)   |         | (async / gated)
                            |                v         v
                        +---+----------------+---------+----+
                        |  Baseline (Python)   Candidate (Rust) |
                        +-----------------------------------+