import base64
import getpass
import hashlib
import os
import sys
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SALT_SIZE = 16
ITERATIONS = 600_000


def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a 32-byte URL-safe base64 Fernet key using PBKDF2HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def compute_sha256(filepath: str) -> str:
    """Calculate the SHA-256 hash of a file to verify integrity."""
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def encrypt_file(input_path: str, output_path: str, password: str) -> None:
    if not os.path.isfile(input_path):
        print(f"Error: Input file '{input_path}' not found.")
        return

    salt = os.urandom(SALT_SIZE)
    key = derive_key(password, salt)
    fernet = Fernet(key)

    with open(input_path, "rb") as f:
        plaintext = f.read()

    ciphertext = fernet.encrypt(plaintext)

    # Store the 16-byte salt at the start of the encrypted file
    with open(output_path, "wb") as f:
        f.write(salt + ciphertext)

    print(f"Encrypted '{input_path}' -> '{output_path}'")
    print(f"Original SHA-256: {compute_sha256(input_path)}")


def decrypt_file(input_path: str, output_path: str, password: str) -> None:
    if not os.path.isfile(input_path):
        print(f"Error: Encrypted file '{input_path}' not found.")
        return

    with open(input_path, "rb") as f:
        data = f.read()

    if len(data) < SALT_SIZE:
        print("Error: Encrypted file is corrupted or too short.")
        return

    salt = data[:SALT_SIZE]
    ciphertext = data[SALT_SIZE:]
    key = derive_key(password, salt)
    fernet = Fernet(key)

    try:
        # Decrypt in memory first so a wrong password never creates an output file
        plaintext = fernet.decrypt(ciphertext)
    except InvalidToken:
        print("Decryption failed: Wrong password or corrupted ciphertext (InvalidToken). No output file created.")
        return

    with open(output_path, "wb") as f:
        f.write(plaintext)

    print(f"Decrypted '{input_path}' -> '{output_path}'")
    print(f"Restored SHA-256: {compute_sha256(output_path)}")


def main():
    if len(sys.argv) != 4 or sys.argv[1] not in ("encrypt", "decrypt"):
        print("Usage:")
        print("  python file_crypto.py encrypt <input_file> <output_file>")
        print("  python file_crypto.py decrypt <encrypted_file> <restored_file>")
        return

    command, src, dst = sys.argv[1], sys.argv[2], sys.argv[3]
    password = getpass.getpass("Enter password (hidden): ")

    if not password:
        print("Error: Password cannot be empty.")
        return

    if command == "encrypt":
        encrypt_file(src, dst, password)
    else:
        decrypt_file(src, dst, password)


if __name__ == "__main__":
    main()
