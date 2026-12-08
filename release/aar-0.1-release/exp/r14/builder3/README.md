# Implementer 3 results, mapped to vector identifiers

Implementer 3 wrote a verifier in Go from the builder edition (second revision) alone, in a separate Codex session with an empty configuration. Its command logs show no read outside its folder, apart from one lookup of where Python's jsonschema package is installed, which it reported itself.

- results-mapped/: one result per vector, copied byte for byte from its outputs and named by the vector the opaque identifier stands for (opaque-id-map.json and probe-id-map-r3.json to r6.json).
  - 315 come from its first return (X001 to X315), unchanged. Their SHA-256 values are in the research archive with the whole return.
  - 23 come from running its preserved verifier binary, unchanged and hash-checked, on vectors written after its edition (X316 to X338, probe-id-map-r3.json). These are its code's results on later vectors, not part of its first return.
  - 15 come from the same binary, run by the author on V14-H71 to H85 under opaque identifiers X339 to X353 (probe-id-map-r4.json), in an order shuffled with a fixed seed and with empty descriptions, as before.

  - 3 come from the same binary on V14-H86 to H88 under X354 to X356 (probe-id-map-r5.json), and 1 on V14-H89 under X357 (probe-id-map-r6.json), round 14i.

Against corpus v14 of round 14i, compare_cleanroom14.py reports 352 agreements and 5 differences: V14-H59 and H73 (provenance after an empty signing certificate list), H60, H69 and H85 (rules stated after its edition).
