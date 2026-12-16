# Build

Bundle `profiles/nginx/1.30.9/bundle` (manifest 7a7eaeb05bcb), replica 127.0.0.1:49729 (floor 104 µs): **Pass**. Runtime answers 3113, misses 0.

Floor measured through the capture rig before each repetition (µs): 96, 104, 96, 120, 118, 136, 96, 101, 84, 104.

Floor in use minus rig floor (the floor in use is the median floor the replica's own answers showed in the warm-up and earlier repetitions) (µs): 4, -10, -2, -23, -21, -40, -1, -5, 13, -7.

Median of first byte measured minus target delay, per repetition (µs): -10, 0, 11, -4, -3, -5, 10, 4, 5, 23.

Timing classes furthest from their targets (answers, median first byte − target, µs): host-empty (10, 82), put-file (10, 80), connection-upper (10, 75), timeout (10, 71), te-trailers (10, 58), upgrade-h2c (10, 58), upgrade-tls (10, 56), cache-control-no-cache (10, 51), connection-list (10, 48), patch-root (10, 47).

- http-core: byte parity 157/157, timing passed, gate Pass (bytes: passed; tools: not measured (waived); timing: passed; fingerprints: not measured (waived); detectors: not measured (waived); consistency: not measured (waived))

Probes: class 3, exact 154.

Not replayed (not HTTP over TCP): 19

Not measured: tools, fingerprints, detectors, consistency, tls.
