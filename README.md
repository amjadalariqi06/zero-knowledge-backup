# Zero-Knowledge Backup

[العربية](README.ar.md)

A hybrid-encryption backup tool: files are encrypted locally before they ever
reach the cloud, so the cloud provider only stores unreadable data
(zero-knowledge).

## The complete security system

| Property | Technique |
|---|---|
| Confidentiality | AES-256-GCM encrypts the data |
| Key distribution | RSA-2048-OAEP wraps the AES session key |
| Integrity | GCM authentication tag + SHA-256 fingerprint of the original |
| Authenticity | RSA-PSS-SHA256 signature over the whole backup |

## Why hybrid encryption?

| | AES-256 alone | RSA-2048 alone | Hybrid (this project) |
|---|---|---|---|
| Speed | Very fast | Slow | Fast |
| File size | Any size | ~190 bytes max (OAEP-SHA256) | Any size |
| Key distribution | Problem: how to deliver the key safely? | Public key can be shared freely | Public key wraps the AES key |

The idea: AES-256-GCM encrypts the data, and RSA-OAEP encrypts only the small
AES key (32 bytes).

## How it works

**Backup**
1. Generate a fresh random AES-256 session key for every backup, plus a random
   12-byte nonce.
2. Encrypt the file with AES-256-GCM — confidentiality plus an integrity tag.
3. Encrypt the AES key with the RSA-2048 public key using OAEP-SHA256 padding.
4. Sign the whole backup with the RSA-PSS-SHA256 private key, and store the
   SHA-256 fingerprint of the original inside an encrypted manifest.
5. Save as a `.zbk` file in ZBK2 format:
   `ZBK2 | key length (2B) | encrypted AES key | nonce | signature length (2B) | signature | ciphertext + tag`

Supports a single file, multiple files, or a whole folder (packed as ZIP before
encryption; restored as a folder by Python, or as a ZIP with a file list and
fingerprints from the GUI). Legacy unsigned ZBK1 backups are still restorable.

**Restore**
1. Verify the digital signature with the public key **before** decrypting — any
   modification is refused immediately.
2. The RSA private key unwraps the AES key, the file is decrypted, and the GCM
   tag is checked.
3. Compare the SHA-256 fingerprint after restore with the original fingerprint
   in the encrypted manifest.

## Running it

**Graphical interface (easiest for a demo):** open `index.html` directly in
your browser — no server, no internet, no installation. Or from the tool
itself: menu option `4`, `python backup_tool.py gui`, or double-click
`open_gui.bat` (Windows). It runs locally with WebCrypto and includes key
generation/loading, drag-and-drop, a `.zbk` structure diagram, a live
operation log, and a one-click **tamper test** that flips a single byte and
proves the restore is refused.

It also includes a **Dashboard** with session statistics, an **Integrity**
check that verifies a backup without restoring it (format / signature / GCM /
fingerprint / manifest, with optional expected-fingerprint comparison),
**Reports** in printable HTML, Markdown and JSON, and **global drag-and-drop**:
drop any file or folder anywhere on the page and it is routed automatically
(`.zbk` backups to restore/integrity, `.pem` keys to key loading, everything
else to sealing).

The GUI and Python are fully cross-compatible (same `.zbk` format, same keys,
including PBES2 password-protected private keys): encrypt in the GUI and
decrypt in Python, or the other way around.

**Command line:**

```bash
pip install -r requirements.txt
python backup_tool.py            # interactive menu
```

Or directly:

```bash
python backup_tool.py genkeys
python backup_tool.py backup sample.txt            # single file, signed
python backup_tool.py backup my_folder             # whole folder
python backup_tool.py backup a.txt b.pdf -o docs.zbk
python backup_tool.py restore sample.txt.zbk restored.txt
python backup_tool.py restore my_folder.zbk restored_folder
```

## Two-minute demo scenario

1. **Generate keys** (option 1) and protect the private key with a password.
   Show `keys/public_key.pem` and `keys/private_key.pem`.
2. **Encrypt `sample.txt`** (option 2), then open the original and
   `sample.txt.zbk` side by side — the content is unreadable.
3. **Restore the file** (option 3) and prove it matches the original.
4. **Tamper test:** change one character inside the `.zbk`, save, and try to
   restore — the tool refuses with a security warning thanks to the GCM tag
   and the signature.

## Expected questions

- **Why not RSA alone?** It is slow, and capped at ~190 bytes with OAEP on a
  2048-bit key — useless for a file.
- **Why not AES alone?** Fast, but key distribution is the problem: whoever
  holds the key can decrypt everything.
- **Why GCM and not CBC?** GCM gives confidentiality + integrity (tag)
  together; CBC needs a separate HMAC.
- **Why OAEP and not PKCS#1 v1.5?** OAEP resists padding-oracle attacks.
- **What if the private key is lost?** The data is gone forever — that is the
  zero-knowledge idea: nobody can recover it for you, not even the cloud
  provider.
- **Why a fresh AES key per backup?** Even if one backup's key leaks, the
  rest stay safe.
- **What does the MAGIC_HEADER as AAD do?** It binds the file header to the
  encryption, so tampering with the header is detected too.
- **Tag vs. digital signature?** The tag proves the data did not change
  (integrity); the signature proves **who** created the backup (authenticity).
  Anyone with the public key can create a backup with a valid tag, but nobody
  can forge your signature.
- **Why RSA-PSS and not PKCS#1 v1.5 for signing?** PSS is the modern standard,
  with random salt that prevents precomputed-signature attacks.
- **Why SHA-256 when there is already a tag?** The fingerprint is independent
  evidence that can be shown and compared externally (before/after), and it
  documents every file inside a bundle individually.

## Security notes

- Never upload `private_key.pem` to the cloud — upload only the `.zbk` file.
  The `.gitignore` in this repo excludes `keys/*.pem` and `*.zbk` so they are
  never committed by accident.
- Generating new keys over old ones makes old backups unrestorable, so the
  tool asks for explicit confirmation before overwriting.
- The private-key password is entered hidden (`getpass`) and never shown on
  screen. It protects the private key file itself, so decrypting in the same
  session where the key is already loaded does not ask for it again; loading
  the protected key file does.
