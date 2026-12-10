# Ed25519 Step-by-Step Teaching Program

An interactive, colorized walk-through of the Ed25519 signature scheme using the official RFC 8032 test vector.

The program shows every intermediate value (hashes, clamping, scalars, points) and pauses so you can read the explanation before continuing. It also demonstrates the twisted Edwards addition law that Ed25519 actually uses.

![img](https://github.com/user-attachments/assets/618b9845-13c7-452d-a7ac-df0778c7d763)



## What it demonstrates

- SHA-512 key expansion and the precise bit operations used for clamping
- Deterministic nonce generation
- Edwards-form point addition (the algebraic replacement for the classical chord-and-tangent rule)
- Scalar multiplication as repeated addition
- Full signing and verification of the RFC 8032 empty-message test vector
- The verification equation $[S]B = R + [k]A$

## Requirements

- Rust (edition 2021) and Cargo
- A terminal that supports ANSI colors (optional but recommended)

## Build and run

```bash
cargo run --release
```

The program will stop after each major step and wait for you to press Enter.

## Dependencies

```toml
curve25519-dalek = { version = "4", features = ["digest"] }
sha2 = "0.10"
hex = "0.4"
```

## Test vector

The program hard-codes the first Ed25519 test vector from RFC 8032:

- Private key: `9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60`
- Message: empty
- Expected public key: `d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a`
- Expected signature: `e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b`

Verification succeeds if the implementation is correct.

## Curve

Ed25519 uses the twisted Edwards curve

```
-x² + y² = 1 + d x² y²
```

over the field $F_{2^{255}-19}$ with

```
d = -121665/121666
```

This curve is birationally equivalent to Curve25519.

## License

Educational example. The cryptographic constructions follow RFC 8032.
