# ZIF (ZIF Is File-vault)

[![Go Version](https://img.shields.io/badge/Go-1.21+-00ADD8?style=flat&logo=go)](https://go.dev/)
[![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen?style=flat)](#key-features)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**ZIF** is a zero-dependency command-line utility written in Go that compresses and encrypts files or directories into a single `.zif` vault. It is powered by **E27**, an experimental, Enigma-inspired 512-bit cryptographic permutation operating in a sponge/duplex mode for authenticated encryption, paired with a custom memory-hard key derivation function.

Every vault also verifies itself: it carries a **key ID** in its header and a **SHA-256 trailer** at its end, so a damaged download, a wrong key file, and a wrong password each produce a different, precise error message.

> [!CAUTION]
> **CRITICAL SECURITY DISCLAIMER**
>
> **E27 is a non-standard, home-grown cryptographic construction that has NOT been peer-reviewed or independently audited.**
>
> - **Do NOT use ZIF/E27 to protect sensitive, financial, medical, legal, or production data.** For real-world security needs, please use battle-tested, standardized tools such as [`age`](https://github.com/FiloSottile/age), `GnuPG`, or `7-Zip` (AES-256).
> - **Configuration space ≠ security:** While E27 boasts a nominal key configuration space of $\approx 2^{47,495}$, its generic security is bounded at $\approx 2^{128}$ by its 256-bit sponge capacity, and its practical security relies heavily on user password entropy and key-file separation.
> - This project was developed for **applied cryptography research, systems engineering, and educational purposes**.

---

## 📖 Overview & Architecture

Unlike standard archive tools that expose filenames and directory structures prior to extraction, ZIF archives and compresses data using **Deflate (ZIP)** _before_ encrypting the stream in **64 KiB chunks**.

```text
[Source File / Folder] ──▶ [ZIP Archive (Deflate)] ──▶ [64 KiB Chunker] ──▶ [E27 Duplex AEAD] ──▶ [Vault (.zif)]
                                                                                   ▲                 + key ID (header)
[Password + 16B Salt]  ──▶ [E27-KDF/2 (32 MiB RAM)] ──▶ [512-bit Session Key K] ───┘                 + SHA-256 (trailer)
                                                                 ▲
[Random Key (7,222 B)] ──▶ [E27 Permutation Core (27 Rotors + Plugboard)] ◀── [Key File (.zifkey.txt)]

```

### Key Features

- **Zero External Dependencies:** Built purely using the Go standard library (`archive/zip`, `crypto/rand`, `crypto/subtle`, `crypto/sha256`, etc.). Compiles into a single cross-platform binary.
- **Two-Factor Offline Design:** Separates the encrypted container (`<stem>.zif`) from the random Enigma key configuration (`<stem>.zifkey.txt`). Without the key file, offline password brute-forcing against the vault is impossible.
- **Self-Verifying Vaults (Format v4):**
- A **SHA-256 trailer** covers the whole vault. It is checked first, before any password work, so a damaged or incomplete file is reported immediately.
- A 4-byte **key ID** in the header distinguishes a wrong key file from a wrong password.
- After compressing, ZIF prints the vault's SHA-256 (identical to `sha256sum file.zif`) and the key ID.

- **Memory-Hard Key Derivation (`E27-KDF/2`):** Inspired by `scrypt`'s ROMix pattern, defaulting to **32 MiB** ($2^{19}$ blocks) and 1,048,576 permutation calls ($\approx 1.75\text{ s}$ per guess on a single CPU thread).
- **Hardened File Extraction & I/O:**
- Full multi-chunk tag verification (`subtle.ConstantTimeCompare`) before releasing any plaintext.
- Buffered random-access chunk reading (`io.ReaderAt`) keeping runtime RAM overhead minimal ($2 \times 64\text{ KiB}$ buffers).
- Built-in defenses against **Zip-Slip** path traversal, **symlink** following, and accidental file overwrites.
- Atomic writes (`.tmp` + rename) with automatic rollback on failure.

---

## 🔬 The E27 Algorithm

E27 translates the mechanical concepts of the classical WWII **Enigma machine** into a modern 512-bit Substitution-Permutation Network (SPN) operating over bytes ($\text{GF}(2^8)$ with irreducible polynomial `0x11D`):

1. **Plugboard Layer ($P$):** A key-dependent 256-byte bijective substitution applied before the first round and after the final round.
2. **27 Virtual Rotors:** Each round $r \in \{0, \dots, 26\}$ uses a distinct effective S-box derived via cyclic offset rotation:
   $$S_r(x) = \mathrm{rot}_r\big[(x + o_r) \bmod 256\big] - o_r \pmod{256}$$

Every generated rotor is filtered during key generation to guarantee **Differential Uniformity ($\text{DU} \le 10$)** and **Nonlinearity ($\text{NL} \ge 94$)**. 3. **Diagonal Shift & Circulant MDS Diffusion:** Byte transposition followed by an $8 \times 8$ circulant Maximum Distance Separable (MDS) matrix (`[1, 1, 4, 1, 8, 5, 2, 9]`, adopted from Whirlpool) with an optimal **branch number of 9** (all 12,869 square submatrices verified invertible). Full 512-bit avalanche is achieved within **2 rounds**. 4. **Sponge/Duplex AEAD:** Operates on a 512-bit state ($r = 256\text{-bit}$ rate, $c = 256\text{-bit}$ capacity), authenticating each 64 KiB chunk with a 128-bit tag bound to the chunk counter and final-chunk flag to prevent truncation or reordering.

---

## 🧾 Vault Format (E27 v4)

```text
offset   size   field
0        4      magic  "E27\x04"
4        1      KDF memory setting (log2 of the block count, default 19)
5        16     salt
21       4      key ID  (= the "Checksum:" line of the key file)
25       ...    records, repeated:  final flag (1) | length (4, big-endian) | ciphertext | tag (16)
end-32   32     SHA-256 of every byte above

```

The **key file format is unchanged** (key version 3). Vaults made by older ZIF versions (E27 v1 to v3) are not readable by this version.

### Verification Order When Opening a Vault

Checks run strictly in the order below so that every failure has a single, unambiguous cause:

| Step  | Check           | Error Message                                                                                                | Meaning                                            |
| ----- | --------------- | ------------------------------------------------------------------------------------------------------------ | -------------------------------------------------- |
| **1** | Header          | `file too short, not a zif vault` / `not a zif vault (unknown format)`                                       | Not a valid `.zif` file                            |
| **1** | Header          | `vault was made by an older zif version (format E27 v3)`                                                     | Open it with the version that created it           |
| **2** | SHA-256 trailer | `vault is damaged or incomplete (SHA-256 checksum mismatch)`                                                 | File was corrupted or download/copy did not finish |
| **3** | Key ID          | `this key file does not belong to this vault (key ID mismatch)`                                              | Wrong key file provided                            |
| **4** | AEAD tags       | `wrong password (the vault file is intact and the key file matches), or the vault was deliberately modified` | Incorrect password or tampered ciphertext          |

Other diagnostic messages you may encounter:

- `key is corrupted (checksum mismatch, check the copy/paste)` — damaged key file or incomplete paste
- `refusing to overwrite existing file` — destination directory is not empty
- `passwords do not match` — confirmation prompt mismatch
- `destination must not be inside the source` — recursive archiving guard triggered

> [!NOTE]
> The SHA-256 trailer detects **accidental** damage only; an attacker who modifies the file intentionally can recompute it. Cryptographic authenticity is still strictly enforced by the per-chunk AEAD tags (verified in the self-test suite).

---

## 📊 Benchmarks & Cryptographic Metrics

Measurements taken on Linux x86-64 (Go 1.24, single thread):

| Metric / Primitive         | E27 / ZIF                                        | Industry Standard Comparison                                          |
| -------------------------- | ------------------------------------------------ | --------------------------------------------------------------------- | ---------------------------- |
| **Nominal Key Space**      | $\approx 2^{47,495}$ ($\approx 10^{14,297}$)     | Enigma M3: $\approx 2^{67}$                                           | AES-256: $2^{256}$           |
| **Generic Security Bound** | $\approx 128\text{-bit}$ (256-bit capacity)      | AES-128: $128\text{-bit}$                                             | AES-256: $256\text{-bit}$    |
| **S-box Quality**          | $\text{DU} \le 10, \text{NL} \ge 94$ (27 rotors) | AES S-box: $\text{DU} = 4, \text{NL} = 112$ (1 fixed S-box)           |
| **AEAD Throughput**        | **14 – 22 MB/s** (1 thread, no SIMD)             | AES-256-GCM (AES-NI): $\approx 11,426\text{ MB/s}$ (~530–800x faster) |
| **KDF Cost (32 MiB)**      | **~1.75 seconds** / guess                        | `scrypt` (32 MiB): ~0.080s                                            | `Argon2id` (32 MiB): ~0.022s |

### Known Limitations

- **No Hardware Acceleration & Cache-Timing Risk:** Uses 434 KiB of secret-indexed lookup tables (`T-tables`), making it slower than hardware-accelerated ciphers and potentially vulnerable to cache-timing side-channel attacks on shared/multi-tenant hosts.
- **Single-Threaded:** Chunk encryption and decryption run sequentially, and decryption performs two passes (full verification pass followed by extraction pass). Opening a vault also reads the file once to verify the SHA-256 trailer.
- **No Minimum Password Policy:** Accepts any non-empty password; users must enforce strong passphrases manually.
- **Format Break:** Vault format v4 is not backward-compatible with vaults created by E27 v3 or earlier.

---

## 🚀 Installation & Usage

### Prerequisites & Build

Requires **Go 1.21+**. No third-party packages are needed.

```bash
git clone [https://github.com/kitsunesan13/zif.git](https://github.com/kitsunesan13/zif.git)
cd zif
go build -o zif ./cmd/zif      # or: make build

```

### Command Syntax

```bash
zif -c <source_file_or_dir> -o <output_dir> [-k <key_dir | key_file.txt>]
zif -d <vault.zif | vault_dir> -o <output_dir> [-k <key_file.txt | key_dir>]
zif -t   # Run built-in cryptographic & extraction self-tests

```

The password is always prompted interactively (input is hidden while typing).

### Examples

#### 1. Encrypt & compress a folder (recommended: save key separately)

```bash
./zif -c ./my_documents -o ./vaults -k ./secure_keys

```

Creates `./vaults/<random_hex>.zif` and `./secure_keys/<random_hex>.zifkey.txt`, then outputs:

```text
Vault:
  -> ./vaults/757463a7c59f5ed8.zif (300691 bytes)
  SHA-256: dee61a29...  757463a7c59f5ed8.zif
Key file (random Enigma configuration):
  -> ./secure_keys/757463a7c59f5ed8.zifkey.txt (9859 bytes)
  Key ID: 6f7ac30a  (stored in the vault; used to match vault and key)

```

#### 2. Decrypt & extract a vault

```bash
./zif -d ./vaults/757463a7c59f5ed8.zif -o ./restored -k ./secure_keys/757463a7c59f5ed8.zifkey.txt

```

> [!TIP]
> Omit `-k` during single-file decryption to paste the `-----BEGIN ZIF KEY-----` block directly into the terminal. Batch-decrypting a directory of vaults always requires `-k <key_folder>`.

#### 3. Run the built-in self-test suite

```bash
./zif -t

```

Verifies MDS invertibility (12,869 submatrices), rotor S-box quality, 4,000-trial avalanche distribution, KDF sensitivity, keystream $\chi^2$ randomness, AEAD tamper rejection, Zip-Slip/symlink defenses, and the vault integrity checks (damage reported via the SHA-256 trailer, tampering with a recomputed trailer still rejected by the cipher, and wrong key file detected via key ID).

---

## 🗂️ Project Layout

```text
cmd/zif/main.go            # Entry point: CLI flag parsing only
internal/
  app/                     # Compress/decompress workflows, help text, CLI commands
    commands.go
    pipeline.go
  archive/archive.go       # ZIP creation and safe extraction (no overwrite, no symlinks)
  e27/                     # Cryptographic core
    enigma.go              # E27 permutation and duplex authenticated encryption
    kdf.go                 # Memory-hard password-based key derivation
    key.go                 # Key generation, key file format, key ID
    vault.go               # Streaming vault writer/reader, SHA-256 trailer check
    sbox.go                # S-box and MDS quality checks
    consts.go              # Format and cipher constants
    selftest.go            # Built-in sanity tests (zif -t)
    e27_test.go            # Runs the self-test under `go test`
  term/term.go             # Hidden terminal password input
  secret/secret.go         # Memory wiping helper

```

---

## 🛠️ Development

```bash
make build     # go build -o zif ./cmd/zif
make test      # go test ./...   (runs the self-test, takes ~15s)
make vet       # go vet ./...
make fmt       # gofmt check/format
make release   # cross-compile into dist/

```

GitHub Actions runs `gofmt`, `go vet`, `go test`, and cross-platform builds on Linux, Windows, and macOS for every push and pull request.

> [!IMPORTANT]
> `*.zif` and `*.zifkey.txt` are excluded in `.gitignore` on purpose. Never commit vaults or key files to version control.

---

## 📚 Documentation & Research Paper

A comprehensive technical monograph analyzing the mathematical formalization, configuration-space combinatorics, empirical benchmarks, source-code audit findings, and comparisons with Enigma and modern standards is available as a PDF:

- **[`ZIF_E27.pdf` — Technical Monograph](https://drive.google.com/file/d/1hYqwFuFbZgL-fYZEq7CKG9ZUtedOYBjN/view?usp=drive_link)**

---

## 🤝 Contributing & Cryptanalysis

Independent cryptanalysis, code reviews, and performance optimizations are warmly welcomed. If you find a differential, linear, integral, algebraic, or implementation flaw in E27 or in the ZIF source code, please open an **Issue** or submit a **Pull Request**.

---

## 📄 License

This project is licensed under the **MIT License** — see the [LICENSE](https://www.google.com/search?q=LICENSE) file for details.

```

### Perubahan utama yang diterapkan untuk GitHub:
* **GitHub Alerts (`[!CAUTION]`, `[!NOTE]`, `[!TIP]`, `[!IMPORTANT]`):** Mengganti *blockquote* biasa menjadi kotak peringatan berwarna resmi bawaan GitHub.
* **Syntax Highlighting & Text Fences:** Menambahkan label `bash` pada perintah CLI dan `text` pada diagram/struktur folder agar tidak salah pewarnaan saat dirender GitHub.
* **Notasi Matematika (`$...$`):** Mengganti tag HTML `<sup>` menjadi sintaks LaTeX bawaan GitHub MathJax agar konsisten dengan rumus S-box.
* **Konsistensi URL & Badges:** Menambahkan badge status Go, Zero-Dependencies, dan lisensi MIT di bagian atas. (Catatan: pastikan URL `git clone` sesuai dengan username GitHub yang aktif—di teks awal tertulis `kitsunesan13/zif.git`, jika di-host di `easyfoxy/zif`, sesuaikan baris tersebut).

```
