# Build

Bundle `profiles/apache-httpd/2.4.65/bundle` (manifest f2da3227f49d), replica 127.0.0.1:56689 (floor 121 µs): **Fail**. Runtime answers 5467, misses 0.

Floor measured through the capture rig before each repetition (µs): 121, 151, 100, 137, 126, 128, 131, 138, 125, 105, 124, 90, 89, 107, 106, 94, 98, 115, 127, 100.

Floor in use minus rig floor (the floor in use is the median floor the replica's own answers showed in the warm-up and earlier repetitions) (µs): 10, -40, 16, -19, -8, -10, -11, -18, -4, 19, -53, -17, -16, -34, -32, -20, -24, -41, -52, -24.

Median of first byte measured minus target delay, per repetition (µs): -30, 8, 14, -6, 3, 6, 1, -2, 17, -5, 4, -1, 2, 4, 1, -3, 4, 3, 10, 2.

Timing classes furthest from their targets (answers, median first byte − target, µs): post-expect-100 (10, -2356), put-file (10, 164), h2-prior-knowledge (10, 101), upgrade-tls (10, 98), pipeline-two (10, 94), host-empty (10, 87), upgrade-h2c (10, 82), host-localhost (10, 75), patch-root (10, 73), put-root (10, 73).

Floors: per class. 8 classes padded to a floor of their own in the last repetition; largest corrections to the base floor (floor samples, µs): limits (60, +18), deep (40, +8), autoindex (60, +3), dotfile (20, -2), notfound (1430, -2), query (110, +1), header (180, +0), normalise (430, +0).

- http-core: byte parity 157/157, timing failed, gate Fail (bytes: passed; tools: not measured (waived); timing: failed; fingerprints: not measured (waived); detectors: not measured (waived); consistency: not measured (waived))
- http-class: byte parity 233/233, timing failed, gate Fail (bytes: passed; tools: not measured (waived); timing: failed; fingerprints: not measured (waived); detectors: not measured (waived); consistency: not measured (waived))

Probes: class 24, exact 276, parametric 90.

Not replayed (not HTTP over TCP): 19

Not measured: tools, fingerprints, detectors, consistency, tls.
