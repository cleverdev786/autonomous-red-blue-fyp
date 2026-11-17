# Safety and evidence contracts

## Authorized scope

Only the registered `vulnerable-store` lab is enabled. SQL injection, reflected XSS and path traversal use the three fixed registered tests. Preserve target/endpoint/method/parameter allowlists, canonical paths, target fingerprints and immutable authorization. No arbitrary host, external URL, payload, shell command, Compose file or evidence path comes from the browser or a scanner.

Authorization is per assessment. Manual and Autonomous execution share scope and Standard budgets. Discovery does not authorize testing. Unsupported/authenticated routes remain explicit coverage gaps. Navigation, polling, refresh and remembered mode never authorize or dispatch work.

## Access boundaries

The application binds to loopback. Trusted-host/origin checks, HttpOnly same-site sessions and CSRF protect application access and mutations. Unique command IDs prevent replay with changed payloads. Foreign origins, oversized/malformed JSON and unknown identifiers fail closed. Health is public but contains no environment, credential or research metadata.

Evidence reads validate assessment/operation/receipt scope, safe paths, bounded sizes and hashes. Redaction excludes credentials and untrusted filesystem paths from events and UI metadata. Persisted records must not acquire authority merely because a caller supplied or rehashed them.

## Execution and isolation

- Fixed registered HTTP steps and tool operations only; no redirects to unapproved destinations, unrestricted scanners or model-generated commands.
- Enforce request/attempt/runtime budgets, queue reservations and target concurrency before effects. Denied work must never reach transport.
- Containers use internal lab networks, unprivileged users, read-only roots, dropped capabilities, no-new-privileges and CPU/memory/PID limits. No Docker socket, host network or arbitrary host mounts.
- The isolated lab has distinct image/container/network/volume identities and no published application port. Its source, runtime identity and external admission are independently checked.
- ZAP is on-demand, digest-pinned and restricted by the target request gate; its API is not publicly published. Its observations remain suspected until independently verified.
- Cancellation stops future scheduling, preserves evidence and records interrupted work. Unknown effects remain inconclusive and are never silently replayed.
- Reset affects only the admitted synthetic target and requires committed evidence, baseline verification and unchanged unrelated runtime identities. Never use broad volume removal or pruning to recover an assessment.

## Truthful results

Confirmed findings require scope-bound controlled execution and an independent deterministic oracle. Missing, timeout, incomplete, tampered or scanner-only evidence cannot become a pass or confirmation. Completion and coverage are separate. Historical assessment history deletion is terminal-only and hides records from history while retaining audit/evidence links.

## Change safety

Preserve recorded datasets/results, runtime databases/evidence, source provenance and external archives. No migration or destructive runtime operation is part of simplification. New code hashes require new externally authorized execution/build manifests; do not edit old evidence to make it match a new checkout.
