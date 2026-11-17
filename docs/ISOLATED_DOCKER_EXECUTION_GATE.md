# Isolated registered execution

The isolated executor accepts one externally authorized, hash-pinned admission for a registered local test. It never creates its own authorization, starts containers or retries ambiguous execution.

Before dispatch it verifies the exact source file manifest, Git identity, Docker context/daemon, image and container identities, ownership labels, health, hardening, network membership, volume ownership and absence of published ports. It rechecks source/runtime after dispatch. Failure preserves bounded raw bytes and never upgrades unverified evidence to a valid result.

The external admission must remain outside the checkout, be canonical, regular, bounded and match the independently supplied SHA-256. Current code/source changes invalidate old admissions; preserve old evidence and obtain a new admission rather than rewriting it.

Target reset requires a committed execution receipt, acts only on the admitted target, verifies the exact baseline/functional checks and ensures unrelated runtime identities remain unchanged. Reset intent/results are write-once; interrupted or ambiguous reset cannot silently retry.

Offline tests use injected Git/Docker replies and synthetic test responses. Passing them proves boundary behavior, not a live container attestation. The separately opt-in Docker tests are described in [testing](TESTING.md).
