# B04 qualification incident

On 2 December 2026, the first checkout-local baseline regression imported the Store before its mutable paths were redirected. The application initializes its default instance on import. That reset the ignored checkout-local database at `data/vulnerable_store.db` and regenerated the default seed and scenario paths. The initial test passed and did not reveal the side effect.

The corrected run directed all three Store settings to a disposable directory. Eight normal regressions passed and the checkout-local metadata and database fingerprint matched before and after that rerun. The tracked application and seed contents matched HEAD. The running Red container used a separate named volume. The recorded Red Docker inventories and MARS refs matched before and after B04. There is no pre-reset copy of the checkout-local database in the incident evidence. The owner directed that the earlier state be left alone.

## Evidence preserved

The original files are under `/tmp/mars-b04-followup.rTQrikRa`. The hashes below identify the existing records and do not represent the database state before the first regression.

| Record pair | SHA-256 of each file |
|---|---|
| `local-fixtures-before-corrected` and `local-fixtures-after-corrected` | `24b3eab1ecfcba04411bf8d9b7038e43bf65dc174674840a26c2dd3f79b85630` |
| `red-before` and `red-after` | `42c8bcb0e4d55e3b16aac45d6f6633425628225fdd225b130377a4bece217d25` |
| `refs-before` and `refs-after` | `f8a188f8c2b422549e5b017fe7633c2b47f96e686a4cbcc3a6ecb7397821b749` |

Use [the isolated command wrapper](run_isolated.py) before importing any application code or collecting qualification tests. It supplies disposable database, seed, scenario, home, temporary, and XDG paths. Keep Docker fixture paths on a disposable tmpfs and check them before importing the application inside the container.
