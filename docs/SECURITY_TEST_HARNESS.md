# Registered security checks

The controlled executor runs three fixed templates: `sqli-login-bypass-001`, `xss-reflection-001` and `path-traversal-private-file-001`. Each sends its registered control/attack steps through an approved transport and returns bounded exchanges. The registry defines endpoint, method, parameters, request cost, timeout and deterministic success oracle.

Tests cannot add arbitrary parameters, URLs or commands. Redirects, transport errors, timeouts, exhausted budgets and cancellations produce bounded failures or inconclusive outcomes. Independent verification re-evaluates the scope-bound result and receipt integrity before confirmation.

See [safety](SAFETY.md), [testing](TESTING.md) and `tests/test_controlled_executor.py` for the positive/denial cases. Synthetic test transports are never live security evidence.
