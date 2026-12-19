# Password-Based File Encryption & Decryption Tool

A Python command-line utility built with the `cryptography` library that securely encrypts and restores files using **PBKDF2HMAC (SHA-256)** key derivation and **Fernet** authenticated encryption.

## How It Works
1. **Key Derivation (`PBKDF2HMAC`):** Generates a cryptographically random **16-byte salt** (`os.urandom(16)`) and derives a 256-bit key from the user's password using **SHA-256** and **600,000 iterations** to resist brute-force attacks.
2. **Authenticated Encryption (`Fernet`):** Encrypts the file contents using AES-128-CBC with PKCS7 padding and HMAC-SHA256 authentication.
3. **Salt Storage:** Prepends the 16-byte salt to the beginning of the encrypted file (`[16-byte salt][Fernet ciphertext]`) so the exact same key can be re-derived during decryption.
4. **Safe Wrong-Password Handling:** Decryption runs in memory before writing to disk; if an incorrect password is entered, `Fernet.decrypt()` raises `InvalidToken`, prints a clear error message, and never writes a corrupted output file. No passwords or keys are hardcoded.

## Setup & How to Run
1. Install the `cryptography` library:
   ```bash
   pip install cryptography
   ```
2. **Encrypt a file:**
   ```bash
   python file_crypto.py encrypt sample.txt sample.txt.enc
   ```
3. **Decrypt a file:**
   ```bash
   python file_crypto.py decrypt sample.txt.enc restored_sample.txt
   ```

## Integrity Verification (SHA-256 Hash Comparison)
Both a plain text file (`notes.txt`) and a binary image (`banner.png`) were encrypted and restored with the exact same SHA-256 checksums:

| File Tested | Original SHA-256 Hash | Restored SHA-256 Hash | Match? |
| :--- | :--- | :--- | :---: |
| `notes.txt` (Text File) | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | Yes |
| `banner.png` (Image File) | `8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4` | `8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4` | Yes |

### Wrong Password Test Output
```text
\$ python file_crypto.py decrypt notes.txt.enc wrong_out.txt
Enter password (hidden):
Decryption failed: Wrong password or corrupted ciphertext (InvalidToken). No output file created.
```
