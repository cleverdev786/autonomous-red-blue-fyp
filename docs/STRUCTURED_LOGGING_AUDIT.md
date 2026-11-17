# Logging and evidence

Lab application events retain bounded schema/version, neutral route, run/request correlation, event category and safe attributes. Structural fields cannot be overridden by caller attributes. Credentials, tokens and unsafe filesystem paths are redacted. Newlines/quotes remain one structured JSON record.

Red assessment events, receipts, findings and evidence are persisted separately by the Red journal. Hashes, scope/operation/plan references, bounded paths and immutable history protect provenance. History deletion hides only eligible terminal records; evidence/audit links remain readable.

The old research AuditService/LogReader and model-call recording are removed. See [safety](SAFETY.md) and the retained logging/evidence tests.
