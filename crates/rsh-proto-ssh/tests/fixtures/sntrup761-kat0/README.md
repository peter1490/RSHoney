# sntrup761 known-answer vector 0

`sk.hex`, `ct.hex` and `ss.hex` are test vector 0 of
draft-josefsson-ntruprime-streamlined-00 (Streamlined NTRU Prime sntrup761, the round-3
parameter set used by OpenSSH's `sntrup761x25519-sha512`). They were taken from the
`tests/data/kat0_*.hex` files of the `sntrup761` crate 0.4.0 (MIT OR Apache-2.0); spaces and
line breaks were removed.

The secret key is a published test value, not a key of any system. `src/sntrup761.rs` uses it
to check encapsulation offline: the test decrypts `ct` with `sk` to recover the encapsulated
input, then re-encapsulates it and must reproduce `ct` and `ss` byte for byte.
