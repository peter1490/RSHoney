# Build

Bundle `profiles/nginx/1.28.3/bundle` (manifest 910b435dd1a7), replica 127.0.0.1:55337 (floor 115 µs): **Pass**. Runtime answers 3113, misses 0.

Floor measured through the capture rig before each repetition (µs): 131, 112, 89, 115, 111, 79, 130, 85, 124, 118.

Floor in use minus rig floor (the floor in use is the median floor the replica's own answers showed in the warm-up and earlier repetitions) (µs): -22, -6, 7, -15, -8, 21, -30, 17, -23, -14.

Median of first byte measured minus target delay, per repetition (µs): -5, -18, 15, 20, -13, -4, 19, -3, 22, -3.

- http-core: byte parity 157/157, timing passed, gate Pass (bytes: passed; tools: not measured (waived); timing: passed; fingerprints: not measured (waived); detectors: not measured (waived); consistency: not measured (waived))

Probes: class 3, exact 154.

Not replayed (not HTTP over TCP): 19

Not measured: tools, fingerprints, detectors, consistency, tls.
