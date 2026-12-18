# Build

Bundle `profiles/nginx/1.28.3/bundle` (manifest 4c1b16565eda), replica 127.0.0.1:59664 (floor 128 µs): **Pass**. Runtime answers 3113, misses 0.

Floor measured through the capture rig before each repetition (µs): 96, 125, 121, 126, 109, 133, 128, 149, 142, 128.

Floor in use minus rig floor (the floor in use is the median floor the replica's own answers showed in the warm-up and earlier repetitions) (µs): 21, -13, -5, -9, 7, -19, -15, -36, -27, -13.

Median of first byte measured minus target delay, per repetition (µs): -12, 13, 7, -4, -17, -9, 3, 8, 1, -2.

Timing classes furthest from their targets (answers, median first byte − target, µs): host-empty (10, 1823), host-duplicate (10, 109), put-file (10, 99), h2-prior-knowledge (10, 82), pipeline-two (10, 58), pipeline-three (10, 53), upgrade-tls (10, 53), forwarded-headers (10, 50), host-addr (10, 49), upgrade-h2c (10, 49).

- http-core: byte parity 157/157, timing passed, gate Pass (bytes: passed; tools: not measured (waived); timing: passed; fingerprints: not measured (waived); detectors: not measured (waived); consistency: not measured (waived))

Probes: class 3, exact 154.

Not replayed (not HTTP over TCP): 19

Not measured: tools, fingerprints, detectors, consistency, tls.
