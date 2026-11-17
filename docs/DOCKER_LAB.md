# Controlled Docker lab

`compose.yaml` defines the registered default lab: `vulnerable-store` and `controlled-executor` on an internal network. Only the app's loopback port 8000 is published. The dashboard itself runs locally on port 8090.

`compose.isolated.yaml` is a complete standalone acceptance lab with distinct resource names and no published app port. Do not combine it with the default file as an override. Current identities and exact isolation-only differences are checked by `services/lab_isolation.py`.

`compose.zap.yaml` is the on-demand ZAP overlay for the default lab. It adds a confined target request gate, digest-pinned scanner, internal-only networking and bounded resources. It is not a general scanner API or authorization to run an active scan.

## Offline configuration verification

```bash
docker compose -f compose.yaml config --quiet
docker compose -f compose.isolated.yaml config --quiet
docker compose -f compose.yaml -f compose.zap.yaml --profile zap config --quiet
```

These validate configuration without starting, building, resetting or stopping containers. [Build provenance](ISOLATED_IMAGE_BUILD_PROVENANCE.md) describes the pinned image/wheel checks. [Safety](SAFETY.md) describes runtime controls.

## Live operations

Start the normal app/lab through `./launch-mars.sh`; stop through `./stop-mars.sh`. Separate live acceptance needs explicit authorization and independently reviewed runtime identities. Do not run an unrestricted scanner, expose the Docker socket, use host networking, attach unrelated containers or prune Docker resources.

All lab files are synthetic. The default lab initializes its baseline on startup. Reset scripts deliberately remove that lab's synthetic volume and recreate the baseline; they are not part of normal shutdown or automatic error recovery.
