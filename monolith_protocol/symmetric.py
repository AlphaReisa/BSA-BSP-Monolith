# Copyright (c) 2025 Asier Bastos
# Licensed under the MIT License - see LICENSE file for details.

import os
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class SymmetricCipher:
    """
    Provides authenticated symmetric encryption using AES-256-GCM.

    This class relies on the 'cryptography' library for secure, hardware-accelerated
    cryptographic primitives. It manages key generation, nonce handling, and tag verification.
    """
    KEY_BYTES = 32  # Standard size for AES-256 (256 bits)
    NONCE_BYTES = 12  # Recommended standard length for GCM nonces (96 bits)
    TAG_BYTES = 16  # Standard GCM authentication tag size (128 bits)

    def generate_key(self) -> bytes:
        """
        Generates a cryptographically secure 256-bit key for AES.

        Returns:
            bytes: A 32-byte key obtained from the operating system's CSPRNG.
        """
        return os.urandom(self.KEY_BYTES)

    def encrypt_data(self, key: bytes, data: bytes, associated_data: bytes = None) -> bytes | None:
        """
        Encrypts and authenticates data using AES-GCM (AEAD).

        The output format is: [ 12-byte Nonce | Ciphertext | 16-byte Tag ].

        Args:
            key (bytes): The 32-byte AES key.
            data (bytes): The plaintext data to encrypt.
            associated_data (bytes, optional): Additional data to authenticate but not encrypt (AAD).

        Returns:
            bytes | None: The combined nonce, ciphertext, and tag package on success.
        """
        if len(key) != self.KEY_BYTES:
            print(f"Error [AES Encrypt]: Invalid key size. Expected {self.KEY_BYTES} bytes.",
                  file=sys.stderr)
            return None
        try:
            aesgcm = AESGCM(key)
            # Generate a fresh, unpredictable nonce for this specific operation (crucial for GCM security)
            nonce = os.urandom(self.NONCE_BYTES)

            # Perform encryption and generate the authentication tag
            ciphertext_and_tag = aesgcm.encrypt(nonce, data, associated_data)

            # Prepend the nonce to the ciphertext+tag package for transmission
            return nonce + ciphertext_and_tag
        except Exception as e:
            print(f"Error during AES-GCM encryption: {e}", file=sys.stderr)
            return None

    def decrypt_data(self, key: bytes, encrypted_data: bytes, associated_data: bytes = None) -> bytes | None:
        """
        Decrypts data encrypted with AES-GCM and verifies its authenticity via the tag.

        Expects input format: [ 12-byte Nonce | Ciphertext | 16-byte Tag ].

        Args:
            key (bytes): The 32-byte AES key.
            encrypted_data (bytes): The data package received (nonce + ciphertext + tag).
            associated_data (bytes, optional): The *same* AAD used during encryption.

        Returns:
            bytes | None: The original plaintext data if decryption and authentication succeed, otherwise None.
        """
        if len(key) != self.KEY_BYTES:
            print(f"Error [AES Decrypt]: Invalid key size. Expected {self.KEY_BYTES} bytes.", file=sys.stderr)
            return None
        min_len = self.NONCE_BYTES + self.TAG_BYTES
        if len(encrypted_data) < min_len:
            print(
                f"Error [AES Decrypt]: Encrypted data is too short (min {min_len} bytes required).",
                file=sys.stderr)
            return None

        try:
            # Extract the components based on known lengths
            nonce = encrypted_data[:self.NONCE_BYTES]
            # Ciphertext + tag is the remainder of the data
            ciphertext_and_tag = encrypted_data[self.NONCE_BYTES:]

            aesgcm = AESGCM(key)
            # Perform decryption and verify the authentication tag simultaneously
            decrypted_data = aesgcm.decrypt(nonce, ciphertext_and_tag, associated_data)
            return decrypted_data
        except InvalidTag:
            # This specific exception is critical for security: it means the MAC verification failed.
            print(
                "Security Alert [AES Decrypt]: Authentication failed (InvalidTag). Data has likely been tampered with or is corrupted.",
                file=sys.stderr)
            return None
        except Exception as e:
            # Catch other potential errors during decryption
            print(f"Error during AES-GCM decryption: {e}", file=sys.stderr)
            return None