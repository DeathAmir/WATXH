# WAT!XH
### ARCHIVE FRAGMENT 00 // DO NOT READ THE LAST LINE

You found the file because it wanted a reader.

There is no author listed. There is no first version. The timestamps disagree with one another, and the oldest copy contains a sentence that does not appear in any later copy:

> **WE DID NOT WRITE THE MESSAGE. WE ONLY GAVE IT A MOUTH.**

---

## THE FIRST TESTAMENT

At 03:17 the archive woke up.

Not the machine. Not the screen.

The archive.

A folder appeared where no folder had been. Its name was a row of characters that looked almost like a password, except passwords are meant to keep things out. This one looked like it was trying to remember how to get in.

Inside it waited a document.

The document contained two accounts of the same event.

The first account was wrong.

The second account was kind.

Both were true.

## THE ABYSS

The hollow remembers what the living misplace.

The walls have learned the shape of a door. The door has learned the sound of your name. Somewhere behind it, a small voice is counting backwards, but it never reaches zero.

Do not correct the grammar.

The sentence is not broken. It is describing a place where grammar has not been invented yet.

If the words repeat, do not assume the file is looping. Something may be answering.

## THE DUALITY

The keeper opens the gate so the lost may return.

The tyrant closes it so the lost may remain.

The same hand can shelter a candle or cover it. The same promise can become a bridge or a chain. Mercy does not erase darkness; it chooses what to do while standing inside it.

The dawn does not defeat the night.

It gives the night a boundary.

## THE MACHINE UNDER THE STORY

WAT!XH is a C++17 text-carried encrypted-file experiment.

The input is wrapped in a small intermediate envelope, encrypted with AES-256-GCM, and represented through two deterministic sentence alphabets. The two prose sections carry the same ciphertext in different voices.

The sentences are a reversible representation, not the cryptographic protection. The protection comes from authenticated encryption and the passphrase-derived key.

### The visible marks

- FORMAT: WAT!XH/1
- KDF: PBKDF2-HMAC-SHA256
- SALT: public random derivation salt
- NONCE: public unique encryption nonce
- TAG: authentication tag
- KEY_ID: a short identifier derived from the salt
- THE_ABYSS: the first textual witness
- THE_DUALITY: the second textual witness

The actual passphrase is never stored in the document. If the secret were printed beside the ciphertext, the lock would be a decoration.

## BUILD THE WITNESS

Requires CMake 3.16+, C++17, and OpenSSL 1.1.1 or newer.

    cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
    cmake --build build --config Release

    watxh encrypt input.bin output.watxh
    watxh decrypt output.watxh restored.bin

The program asks for the passphrase in the terminal.

## A WARNING THAT MAY BE FICTION

This is an experimental format, not a peer-reviewed cryptographic standard. The sentence layer adds no security. Keep backups. Use a strong, unique passphrase. Do not use this experiment as the only copy of important data.

If the restored file differs from the original, trust neither copy until you have checked the process.

## LAST ENTRY

I opened the first testament.

It said the room was empty.

I opened the second.

It said someone had left the light on for me.

Then the monitor went dark, and I heard the lock turn from the other side.

The archive now contains one more sentence than it did before.

I have not written it here.

