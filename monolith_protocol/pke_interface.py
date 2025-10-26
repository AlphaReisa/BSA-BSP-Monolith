# Copyright (c) 2025 Asier Bastos
# Licensed under the MIT License - see LICENSE file for details.

from abc import ABC, abstractmethod
from typing import Tuple


class PKEInterface(ABC):
    """
    Abstract Base Class defining the interface for a Post-Quantum
    Public Key Encryption (PKE) or Key Encapsulation Mechanism (KEM).

    All concrete PQC implementations (e.g., BSA_PKE, BSP_PKE) must adhere to this interface
    for seamless integration into the Monolith hybrid protocol. Keys and ciphertexts
    are consistently represented as raw bytes.
    """

    @abstractmethod
    def generate_keys(self) -> Tuple[bytes, bytes]:
        """
        Generates a new PKE key pair.

        Returns:
            Tuple[bytes, bytes]: (public_key, secret_key) as bytes.

        Raises:
            Exception: On cryptographic failure during key generation.
        """
        pass

    @abstractmethod
    def encapsulate(self, pk: bytes) -> Tuple[bytes, bytes]:
        """
        Generates a shared secret and its ciphertext (encapsulation) for a public key (KEM mode).

        Args:
            pk (bytes): The recipient's public key (encapsulation key).

        Returns:
            Tuple[bytes, bytes]: (ciphertext, shared_secret) as bytes.

        Raises:
            Exception: On cryptographic failure during encapsulation.
        """
        pass

    @abstractmethod
    def decapsulate(self, sk: bytes, ciphertext: bytes) -> bytes | None:
        """
        Recovers the shared secret from a ciphertext using the secret key (KEM mode).

        This operation must internally perform all necessary validity checks, including
        verification against chosen-ciphertext attacks (CCA security).

        Args:
            sk (bytes): The recipient's secret key (decapsulation key).
            ciphertext (bytes): The received KEM ciphertext.

        Returns:
            bytes | None: The shared secret if decapsulation succeeds and the ciphertext is valid,
                          otherwise None.
        """
        pass
