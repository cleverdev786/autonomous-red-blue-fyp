# Retained UI-24 / UI-25 evidence

`before-*.png` and `after-*.png` pair the loading and Manual workspace surfaces at 390/1440px, light/dark. Before production source is commit `2c413db`; both versions use the same synthetic fixture harness. These compare this verification slice's contrast, heading and table fixes. They are not real assessments or reconstructed historical redesign screenshots.

- `visual-manifest.json`: hashes for all 16 retained comparison images.
- `browser-results.json`: 143 Firefox layout/media/axe cases and five keyboard journeys.
- `keyboard-results.json`: targeted rerun of the keyboard journeys.
- `contrast-review.json`: detailed review of axe's clipped-cell/overlapping-layer incomplete results. The full run additionally asserts dialog computed contrast.

These are historical verification artifacts for the recorded revision. They remain unchanged and do not certify the simplified checkout. Current reproduction and acceptance scope are in [testing](../../docs/TESTING.md), [the retained acceptance contract](../plan.md) and [simplification progress](../simplification.md).
