# Build

Bundle `profiles/wordpress/7.2.0/bundle` (manifest b92e7b76642d), replica 127.0.0.1:62044 (floor 138 µs): **Pass**. Runtime answers 154, misses 0.

Floor measured through the capture rig before each repetition (µs): 143, 151, 128, 120, 168, 121, 134, 138, 96, 153.

Floor in use minus rig floor (the floor in use is the median floor the replica's own answers showed in the warm-up and earlier repetitions) (µs): 26, 38, 63, 71, 28, 75, 55, 53, 94, 38.

Median of first byte measured minus target delay, per repetition (µs): 27, 17, -24, 10, -9, -13, -9, -6, 7, 11.

Timing classes furthest from their targets (answers, median first byte − target, µs): http-host-unknown (10, 73), http-host-addr (10, 55), http-keepalive-two (10, 46), http-readme (10, -44), admin (10, -16), root (10, 13), feed (10, -11), user-enum (10, -11), xmlrpc (10, 10), login (10, -9).

Floors: per class. 12 classes padded to a floor of their own in the last repetition; largest corrections to the base floor (floor samples, µs): http-host-unknown (10, +71), http-readme (10, -70), http-host-addr (10, +60), http-keepalive-two (10, +44), rest (20, +29), admin (10, -19), login (10, -17), root (10, +13), xmlrpc (10, -12), user-enum (10, -11).

- wordpress: byte parity 13/13, timing passed, gate Pass (bytes: passed; tools: not measured (waived); timing: passed; fingerprints: not measured (waived); detectors: not measured (waived); consistency: not measured (waived))

Probes: exact 12, parametric 1.

Not replayed (not HTTP over TCP): 229

Not measured: tools, fingerprints, detectors, consistency, tls.
