# Build

Bundle `profiles/nginx/1.30.9/bundle` (manifest 7a7eaeb05bcb), replica 127.0.0.1:64464 (floor 110 µs): **Pass**. Runtime answers 3113, misses 0.

Floor measured through the capture rig before each repetition (µs): 96, 110, 97, 108, 119, 190, 122, 117, 103, 84.

Correction added to the rig floor, from the replica's own answers in the warm-up and earlier repetitions (µs): -3, -2, -10, -7, -8, -10, -16, -15, -15, -13.

Median of first byte measured minus target delay, per repetition (µs): 2, -18, 5, -3, -17, -92, 2, 0, 17, 40.

- http-core: byte parity 157/157, timing passed, gate Pass (bytes: passed; tools: not measured (waived); timing: passed; fingerprints: not measured (waived); detectors: not measured (waived); consistency: not measured (waived))

Probes: class 3, exact 154.

Not replayed (not HTTP over TCP): 19

Not measured: tools, fingerprints, detectors, consistency, tls.
