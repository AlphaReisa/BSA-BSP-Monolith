# Copyright (c) 2025 Asier Bastos
# Licensed under the MIT License - see LICENSE file for details.

import sys
from typing import Type

# Cryptography library imports for KDF and AES GCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Import components from the current package
from .pke_interface import PKEInterface
from .symmetric import SymmetricCipher

# --- Constants ---
SYMMETRIC_KEY_BITS = 256  # Using AES-256
SYMMETRIC_KEY_BYTES = SYMMETRIC_KEY_BITS // 8


# --- Protocol Class ---

class MonolithProtocol:
    """
    Implements the Monolith hybrid encryption protocol (KEM-DEM).

    Orchestrates key generation, device pairing, and the KEM-DEM workflow
    using an injected PKEInterface implementation (BSA or BSP variant)
    combined with AES-GCM symmetric encryption (DEM).
    """

    def __init__(self, pke_class: Type[PKEInterface], pke_args: dict = None):
        """
        Initializes the protocol with a specific PKE implementation class.

        Args:
            pke_class (Type[PKEInterface]): The PKE class to instantiate.
            pke_args (dict, optional): Keyword arguments for the pke_class constructor.
        """
        if not issubclass(pke_class, PKEInterface):
            raise TypeError("pke_class must inherit from PKEInterface")

        # Instantiate the selected PKE/KEM engine
        try:
            self.pke_system: PKEInterface = pke_class(**(pke_args or {}))
        except Exception as e:
            raise RuntimeError(f"Failed to initialize PKE system ({pke_class.__name__}): {e}") from e

        self.aes_system = SymmetricCipher()

        # In-memory storage for demonstration
        self.device_keys = {}  # Stores {'device_id': {'pk': bytes, 'sk': bytes}}
        self.paired_keys = {}  # Stores {'device_id_A': {'device_id_B': pk_B_bytes}}

        # Identify KEM type for conditional logic and naming
        self._kem_tag = "BSA" if pke_class.__name__ == 'BSA_PKE' else "BSP"
        print(f"MonolithProtocol initialized successfully with KEM type: {self._kem_tag}")

    def add_device(self, device_id: str):
        """Generates and stores PKE keys for a new device."""
        if device_id in self.device_keys:
            print(f"Info: Device '{device_id}' already registered.")
            return
        try:
            print(f"Generating {self._kem_tag} key pair for device '{device_id}'...")
            pk, sk = self.pke_system.generate_keys()
            self.device_keys[device_id] = {'pk': pk, 'sk': sk}
            print(f"    -> Key pair stored for '{device_id}'.")
        except Exception as e:
            raise RuntimeError(f"Key generation failed for {device_id}") from e

    def pair_devices(self, device_id_A: str, device_id_B: str) -> bool:
        """
        Simulates secure pairing by exchanging public keys.
        Requires both devices to be registered prior to pairing.
        """
        if device_id_A not in self.device_keys or device_id_B not in self.device_keys:
            print(f"Error: Pairing requires both devices ('{device_id_A}', '{device_id_B}') to be registered.",
                  file=sys.stderr)
            return False

        pk_B = self.device_keys[device_id_B]['pk']
        pk_A = self.device_keys[device_id_A]['pk']
        # Store B's PK for A, and A's PK for B
        self.paired_keys.setdefault(device_id_A, {})[device_id_B] = pk_B
        self.paired_keys.setdefault(device_id_B, {})[device_id_A] = pk_A
        print(f"Pairing successful: '{device_id_A}' <-> '{device_id_B}'.")
        return True

    def _derive_aes_key_from_shared_secret(self, shared_secret: bytes) -> bytes:
        """Derives AES key from KEM shared secret using HKDF-SHA256 for key separation."""
        try:
            hkdf = HKDF(
                algorithm=hashes.SHA256(),
                length=SYMMETRIC_KEY_BYTES,
                salt=None,
                info=b'BSA/BSP-Monolith AES-GCM Key v1.0',  # Context string for domain separation
            )
            derived_key = hkdf.derive(shared_secret)
            if len(derived_key) != SYMMETRIC_KEY_BYTES:
                raise RuntimeError("HKDF output length mismatch")
            return derived_key
        except Exception as e:
            raise RuntimeError(f"AES key derivation failed: {e}") from e

    def encrypt_and_prepare_upload(self, from_device_id: str, to_device_id: str, data: bytes,
                                   file_name: str) -> dict | None:
        """
        Performs KEM-DEM hybrid encryption (KEM encaps + HKDF + AES Encrypt).

        Returns: Dictionary with ciphertexts and suggested filenames, or None on failure.
        """
        if from_device_id not in self.device_keys or \
                from_device_id not in self.paired_keys or \
                to_device_id not in self.paired_keys[from_device_id]:
            print(f"Error [Encrypt]: Pairing not found for '{from_device_id}' -> '{to_device_id}'.", file=sys.stderr)
            return None

        print(f"Encrypting '{file_name}' from '{from_device_id}' for '{to_device_id}' ({self._kem_tag})...")
        try:
            # 1. KEM encapsulation
            pk_recipient = self.paired_keys[from_device_id][to_device_id]
            kem_ciphertext, shared_secret = self.pke_system.encapsulate(pk_recipient)
            if shared_secret is None: raise Exception("KEM encapsulation failed.")
            print(f"    1. {self._kem_tag} encapsulation successful.")

            # 2. Derive AES key via HKDF
            aes_key = self._derive_aes_key_from_shared_secret(shared_secret)
            print(f"    2. AES-256 key derived via HKDF.")

            # 3. AES-GCM encryption (DEM)
            aes_ciphertext = self.aes_system.encrypt_data(aes_key, data)
            if aes_ciphertext is None: raise Exception("AES-GCM encryption failed.")
            print(f"    3. AES-GCM encryption successful.")

        except Exception as e:
            print(f"Error during hybrid encryption: {e}", file=sys.stderr)
            return None

        # Define artifact names based on KEM type
        keywrap_ext = "bsa.keywrap" if self._kem_tag == "BSA" else "bsp.keywrap"
        cloud_file_name = f"{file_name}.{from_device_id}_to_{to_device_id}.enc"
        cloud_keywrap_name = f"{file_name}.{from_device_id}_to_{to_device_id}.{keywrap_ext}"

        return {
            'data_ciphertext': aes_ciphertext,
            'key_ciphertext': kem_ciphertext,
            'cloud_file_name': cloud_file_name,
            'cloud_keywrap_name': cloud_keywrap_name
        }

    def download_and_decrypt(self, device_id: str, data_ciphertext: bytes, key_ciphertext: bytes) -> bytes | None:
        """
        Performs KEM-DEM decryption (KEM Decapsulate + HKDF + AES Decrypt).

        Args:
            device_id (str): ID of the decrypting device.
            data_ciphertext (bytes): The AES ciphertext.
            key_ciphertext (bytes): The KEM ciphertext.

        Returns: Original plaintext data on success, or None on failure.
        """
        if device_id not in self.device_keys:
            print(f"Error [Decrypt]: Key material for device '{device_id}' not found.", file=sys.stderr)
            return None

        print(f"Device '{device_id}' attempting decryption using {self._kem_tag}...")
        try:
            sk_device = self.device_keys[device_id]['sk']

            # Conditionally retrieve PK if using BSA PKE (required for CCA check)
            if self._kem_tag == "BSA":
                pk_device = self.device_keys[device_id]['pk']
                # Call BSA's decapsulate requiring sk, ct, and pk
                shared_secret = self.pke_system.decapsulate(sk_device, key_ciphertext, pk_device)
            else:
                # Call standard KEM decapsulate (BSP/Kyber)
                shared_secret = self.pke_system.decapsulate(sk_device, key_ciphertext)

            # Check if decapsulation failed (e.g., CCA check failure)
            if shared_secret is None:
                print(f"Error [Decrypt]: {self._kem_tag} decapsulation failed. Ciphertext rejected.", file=sys.stderr)
                return None
            print(f"    1. {self._kem_tag} decapsulation successful.")

            # 2. Derive AES Key via HKDF
            aes_key = self._derive_aes_key_from_shared_secret(shared_secret)
            print(f"    2. AES-256 key derived via HKDF.")

            # 3. AES-GCM decryption and authentication check (DEM)
            decrypted_data = self.aes_system.decrypt_data(aes_key, data_ciphertext)
            if decrypted_data is None:
                print(f"Error [Decrypt]: AES-GCM decryption/verification failed.", file=sys.stderr)
                return None
            print(f"    3. AES-GCM decryption and verification successful.")

            return decrypted_data

        except Exception as e:
            print(f"Unexpected error during hybrid decryption: {e}", file=sys.stderr)
            return None
