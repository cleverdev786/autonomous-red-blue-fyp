# Isolated image build provenance

The Dockerfile pins the Python 3.13 Linux AMD64 child manifest to `sha256:8fb4cfa1a2616d7b8e0c2175cc6ad68f5729c34ea8488c0b360d2934b7be9024`. Installation uses the official HTTPS PyPI index, `--require-hashes`, binary wheels only and then local package installation with `--no-deps --no-build-isolation`.

The original independently verified Gate 5A-N evidence set has 33 wheel artifacts. Its evidence index SHA-256 is `5a251d0a4911a15e2a5dbebcd673dc59595aa1b106777d988c1fd3788f81fd43`. External evidence, wheel bytes and source records remain unchanged.

The current runtime lock selects 30 of those exact wheel hashes: GitPython, gitdb and smmap were retired with Git/patch automation. `scripts/verify_isolated_build_inputs.py` still verifies all 33 original wheel artifacts, image descriptors, closure and the externally pinned index. It derives the current lock by excluding exactly those three packages and compares current project roots with the verified roots minus GitPython.

The verifier checks the Dockerfile's explicit COPY roots, build-context secret/cache exclusions, locked hashes and installation protocol. Its CLI additionally requires externally approved clean source HEAD/tree on the authorized `development` branch. An uncommitted simplification checkout is not a live-build attestation.

```bash
.venv/bin/python scripts/verify_isolated_build_inputs.py \
  --repo /absolute/approved/clean-checkout \
  --evidence /absolute/external/evidence-directory \
  --evidence-index-sha256 <independent-index-sha256> \
  --expected-head <approved-commit> --expected-tree <approved-tree>
```

This command is offline and does not build or start Docker. Synthetic verifier tests exercise success, digest drift, unexpected COPY sources, lock changes and symlink/tampered wheel denial. Actual image building and runtime testing require separate authorization and fresh reviewed source provenance.
