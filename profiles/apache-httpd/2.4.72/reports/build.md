# Build

Bundle `profiles/apache-httpd/2.4.72/bundle` (manifest ed119028c6c6), replica 127.0.0.1:60245 (floor 121 µs): **Pass**. Runtime answers 5467, misses 0.

Floor measured through the capture rig before each repetition (µs): 119, 104, 108, 116, 106, 103, 126, 126, 122, 95, 121, 113, 121, 120, 131, 104, 124, 122, 121, 124.

Floor in use minus rig floor (the floor in use is the median floor the replica's own answers showed in the warm-up and earlier repetitions) (µs): -2, 2, -6, -14, -3, 2, -21, -20, -14, 14, 4, 8, 0, 2, -8, 19, -2, 0, 0, -2.

Median of first byte measured minus target delay, per repetition (µs): -13, -9, 1, 3, 25, 5, 10, 17, 17, -1, -6, 0, 4, 3, 0, -5, -1, -7, 3, -10.

Timing classes furthest from their targets (answers, median first byte − target, µs): post-expect-100 (10, -617), host-empty (10, 93), keepalive-default-11 (10, 85), cache-control-no-cache (10, 77), upgrade-h2c (10, 77), h2-prior-knowledge (10, 72), timeout (10, 70), pipeline-two (10, 62), put-file (10, 60), put-root (10, 59).

Floors: per class. 8 classes padded to a floor of their own in the last repetition; largest corrections to the base floor (floor samples, µs): limits (60, +19), deep (40, +11), autoindex (60, -6), dotfile (20, -6), normalise (430, -4), header (180, -3), query (110, +3), notfound (1430, +0).

- http-core: byte parity 157/157, timing passed, gate Pass (bytes: passed; tools: not measured (waived); timing: passed; fingerprints: not measured (waived); detectors: not measured (waived); consistency: not measured (waived))
- http-class: byte parity 233/233, timing passed, gate Pass (bytes: passed; tools: not measured (waived); timing: passed; fingerprints: not measured (waived); detectors: not measured (waived); consistency: not measured (waived))

Probes: class 24, exact 276, parametric 90.

Not replayed (not HTTP over TCP): 19

Not measured: tools, fingerprints, detectors, consistency, tls.
