# Build

Bundle `profiles/nginx/1.30.9/bundle` (manifest 8b6117a65c25), replica 127.0.0.1:53792 (floor 158 µs): **Pass**. Runtime answers 3113, misses 0.

Floor measured through the capture rig before each repetition (µs): 231, 721, 182, 145, 146, 122, 166, 135, 126, 158.

Floor in use minus rig floor (the floor in use is the median floor the replica's own answers showed in the warm-up and earlier repetitions) (µs): -105, -511, 13, 31, 21, 25, -29, 0, 4, -32.

Median of first byte measured minus target delay, per repetition (µs): 176, -32, -46, -32, -61, -37, -9, -27, -27, -23.

Timing classes furthest from their targets (answers, median first byte − target, µs): host-empty (10, 2523), keepalive-default-11 (10, 86), accept-none (10, -59), accept-bogus (10, -58), ae-gzip (10, -57), pipeline-head-get (10, 55), post-static (10, -54), bad-method (60, -52), host-underscore (10, -52), ae-gzip-html (10, -51).

- http-core: byte parity 157/157, timing passed, gate Pass (bytes: passed; tools: not measured (waived); timing: passed; fingerprints: not measured (waived); detectors: not measured (waived); consistency: not measured (waived))

Probes: class 3, exact 154.

Not replayed (not HTTP over TCP): 19

Not measured: tools, fingerprints, detectors, consistency, tls.
