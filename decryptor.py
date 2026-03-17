"""
decryptor.py - Runs on Windows 10 VICTIM VM.

Restores files encrypted by encryptor.py once the AES key
has been recovered via any of the three forensic methods:
  - From listener.py log (server-side)
  - From Wireshark capture + RSA decryption
  - From Volatility memory dump

Usage:
    python decryptor.py <aes_key_hex>

Example:
    python decryptor.py a3f1c2d4e5b6a7f8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2
"""

import os
import sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7

# ─── CONFIGURATION ────────────────────────────────────────────────────────────

TARGET_DIR = r"C:\lab\targets"

# ──────────────────────────────────────────────────────────────────────────────


def decrypt_file(enc_filepath, aes_key):
    """
    Decrypts a single .enc file.
    Expects format: [IV (16 bytes)][ciphertext]
    Restores original filename (strips .enc extension).
    """
    with open(enc_filepath, "rb") as f:
        data = f.read()

    iv         = data[:16]
    ciphertext = data[16:]

    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    # Remove PKCS7 padding
    unpadder = PKCS7(128).unpadder()
    plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()

    # Restore original file
    original_path = enc_filepath[:-4]   # strip .enc
    with open(original_path, "wb") as f:
        f.write(plaintext)

    os.remove(enc_filepath)
    print(f"    [+] Decrypted: {os.path.basename(enc_filepath)} -> {os.path.basename(original_path)}")


def run(aes_key_hex):
    print("=" * 55)
    print("  RANSOMWARE SIMULATOR - DECRYPTOR")
    print("=" * 55)

    # Parse AES key from hex
    try:
        aes_key = bytes.fromhex(aes_key_hex.strip())
        if len(aes_key) != 32:
            print("[-] AES key must be 32 bytes (64 hex characters) for AES-256.")
            return
    except ValueError:
        print("[-] Invalid hex string for AES key.")
        return

    print(f"[+] AES key: {aes_key_hex[:16]}...{aes_key_hex[-16:]}")

    # Find all .enc files in target directory
    enc_files = [
        os.path.join(TARGET_DIR, f)
        for f in os.listdir(TARGET_DIR)
        if f.endswith(".enc") and os.path.isfile(os.path.join(TARGET_DIR, f))
    ]

    if not enc_files:
        print(f"[-] No .enc files found in {TARGET_DIR}")
        return

    print(f"[*] Decrypting {len(enc_files)} file(s)...")
    errors = 0
    for enc_file in enc_files:
        try:
            decrypt_file(enc_file, aes_key)
        except Exception as e:
            print(f"    [-] Failed to decrypt {os.path.basename(enc_file)}: {e}")
            errors += 1

    print()
    if errors == 0:
        print("[+] All files restored successfully.")
    else:
        print(f"[!] Completed with {errors} error(s). Check AES key is correct.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python decryptor.py <aes_key_hex>")
        print("Example: python decryptor.py a3f1c2...b2")
        sys.exit(1)

    run(sys.argv[1])
