# WAT!XH Language 1.0

WAT!XH is a compact source language with its own file format, parser, encrypted-source container and compiler driver. The compiler translates WAT!XH source into Jau source and delegates native code generation to the Jau AOT backend. The resulting executable is a real platform-native binary; it is not a VM script renamed to .exe.

## Source file

Use the `.watxh` extension:

```watxh
w232349wd98s {
    wiei2:dol:we20("Hello from WAT!XH");
    wiei2:dol:we20(2026);
    r3turn:0;
}
```

The outer `w232349wd98s { ... }` block is the program body. `wiei2:dol:we20(...);` writes a string or integer to standard output. `r3turn:N;` returns an integer process exit code. Statements are semicolon-terminated.

## Encrypted source

`watxhc seal input.watxh output.wxe` encrypts the source into the binary WXE1 container using AES-256-GCM and PBKDF2-HMAC-SHA256 (300,000 iterations), with a random 16-byte salt and 12-byte nonce. The passphrase is prompted interactively and is never placed on the command line.

The compiler recognizes WXE1 files automatically and prompts for the passphrase before parsing. Authentication failure rejects the source.

## Compile to native executable

Windows x64:

```powershell
watxhc compile hello.watxh -o hello.exe --target windows-x86_64 --jauc .\jauc.exe
```

Linux x64:

```bash
watxhc compile hello.watxh -o hello --target linux-x86_64 --jauc ./jauc
```

Emit actual target assembly:

```bash
watxhc asm hello.watxh -o hello.s --target linux-x86_64 --jauc ./jauc
```

Validate syntax without generating a binary:

```bash
watxhc check hello.watxh
```

Supported target names are inherited from Jau: `windows-x86`, `windows-x86_64`, `linux-x86`, and `linux-x86_64`.

## Current language boundary

Version 1.0 intentionally implements a small, strict language surface: output of string/integer literals and an integer return code. Unsupported syntax fails with a parser diagnostic. Variables, expressions, functions, imports and control flow are not implemented yet; they should be added as real language features with parser and compiler tests, not silently accepted.
