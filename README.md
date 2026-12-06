# WAT!XH // THE TWO TESTAMENTS

> The file speaks twice. Neither voice is the key.

W A T ! X H — 0x00 — THE ABYSS / THE DUALITY

This repository is a C++17 reference implementation of a text-carried encrypted file format.

## The two voices

- THE ABYSS — uncanny, fractured micro-sentences. The grammar is bent; the underlying byte stream is not.
- THE DUALITY — a more legible sequence built around mercy and ruin, light and shadow.

Both sections encode the same authenticated ciphertext. They are alternate textual representations, not separate plaintexts. Prose is not cryptography.

## The procession

source bytes -> WXI1 intermediate envelope -> PBKDF2-HMAC-SHA256 -> AES-256-GCM -> ciphertext -> THE ABYSS + THE DUALITY

## Build

Requires CMake 3.16+, a C++17 compiler, and OpenSSL 1.1.1+ (3.x recommended).

    cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
    cmake --build build --config Release

## Use

    watxh encrypt input.bin output.watxh
    watxh decrypt output.watxh restored.bin

The program prompts for a passphrase. It does not accept a secret embedded in the document.

## Visible fields

The text document carries format version, KDF identifier and work factor, salt, nonce, GCM authentication tag, payload length, key identifier, and both prose encodings. These are public parameters. The passphrase is never written to the file. Embedding the actual secret would let anyone decrypt the document.

## Format notes

- The intermediate envelope begins with WXI1 and contains a length-prefixed copy of source bytes.
- PBKDF2-HMAC-SHA256 derives a 256-bit key from the passphrase and random salt.
- AES-256-GCM authenticates the encrypted envelope.
- Each ciphertext byte maps reversibly to one sentence in either phrase alphabet.
- Random salt and nonce are generated for every encryption.

This is a reference format, not a peer-reviewed cryptographic standard. The prose layer adds no cryptographic strength.

## A fragment

THE ABYSS: The hollow remembers. The candle devours. The nameless waits.

THE DUALITY: The keeper shelters. The tyrant consumes. The dawn forgives.

These lines are atmosphere, not sample ciphertext.
