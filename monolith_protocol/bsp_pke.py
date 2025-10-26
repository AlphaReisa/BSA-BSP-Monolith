# Copyright (c) 2025 Asier Bastos
# Licensed under the MIT License - see LICENSE file for details.

import numpy as np
from typing import Tuple
import sys

from .pke_interface import PKEInterface

# --- ML-KEM-1024 size constants (NIST Level 5) ---
# Sizes are defined manually as the library may not expose them consistently.
PK_BYTES = 1568  # Encapsulation Key (ek) size
SK_BYTES = 3168  # Decapsulation Key (dk) size
CT_BYTES = 1568  # Ciphertext size
SS_BYTES = 32  # Shared Secret (key) size

# --- KEM engine import and verification ---

_KYBER_AVAILABLE = False
ML_KEM_1024 = None

try:
    # Attempt to import the static ML_KEM_1024 object as per documentation
    from kyber_py.ml_kem import ML_KEM_1024

    # Verify that the loaded object exposes the essential key generation method
    if not hasattr(ML_KEM_1024, 'keygen'):
        raise AttributeError("ML_KEM_1024 object does not expose keygen method.")

    _KYBER_AVAILABLE = True
    print(
        f"kyber-py (ML-KEM-1024) loaded for BSP. Constants (PK={PK_BYTES}, SK={SK_BYTES}, CT={CT_BYTES}, SS={SS_BYTES} bytes).")

except ImportError:
    # Handle failure if the external module or package structure is missing
    print("Warning: kyber-py module or ML_KEM_1024 object not found. BSP option unavailable.", file=sys.stderr)
except AttributeError as e:
    # Handle failure if the static object is present but lacks expected methods
    print(f"Warning: ML_KEM_1024 object is incomplete ({e}). BSP option unavailable.", file=sys.stderr)
except Exception as e:
    print(f"Fatal Warning: Unexpected error during ML-KEM setup: {e}", file=sys.stderr)


# --------------------------------------------------------------------------------------------------

class BSP_PKE(PKEInterface):
    """
    PKEInterface implementation utilizing the standard ML-KEM (Kyber) via the kyber-py library.
    Adapts ML-KEM methods (ek, dk, key) to the generic interface (pk, sk, ss).
    This represents the standards-compliant PQC primitive.
    """

    def __init__(self, seed_obj: np.random.Generator = None):
        """Initializes the BSP PKE engine using ML-KEM-1024."""
        if not _KYBER_AVAILABLE or ML_KEM_1024 is None:
            # Check flag set during module import
            raise RuntimeError("kyber-py library is not available. Cannot initialize BSP_PKE.")

        # Store the static ML_KEM_1024 object for method access
        self.kyber = ML_KEM_1024

    def generate_keys(self) -> Tuple[bytes, bytes]:
        """Generates a standard ML-KEM key pair (ek, dk) mapped to (pk, sk)."""
        try:
            # keygen() returns (ek, dk)
            ek, dk = self.kyber.keygen()

            # Input validation check
            if len(ek) != PK_BYTES or len(dk) != SK_BYTES:
                raise ValueError(
                    f"ML-KEM key generation produced unexpected key lengths (EK: {len(ek)}, DK: {len(dk)}).")

            # Return (ek, dk) as (pk, sk)
            return ek, dk
        except Exception as e:
            print(f"Error during ML-KEM key generation: {e}", file=sys.stderr)
            raise RuntimeError("ML-KEM key generation failed") from e

    def encapsulate(self, pk: bytes) -> Tuple[bytes, bytes]:
        """
        Encapsulates a shared secret using the recipient's public key (ek).
        Implements the KEM standard operation: ss, ct = KEM.encaps(pk).

        Args:
            pk (bytes): The recipient's encapsulation key (ek).

        Returns:
            Tuple[bytes, bytes]: (ciphertext, shared_secret)
        """
        if len(pk) != PK_BYTES:
            raise ValueError(f"Invalid ML-KEM public key length: expected {PK_BYTES}, got {len(pk)}.")
        try:
            # kyber-py returns (key, ct). 'key' is the shared secret (SS).
            ss, ct = self.kyber.encaps(pk)

            # Output validation check
            if len(ss) != SS_BYTES or len(ct) != CT_BYTES:
                raise ValueError(f"ML-KEM encapsulation produced unexpected lengths (CT: {len(ct)}, SS: {len(ss)}).")

            # Return consistently as (ciphertext, shared_secret)
            return ct, ss
        except Exception as e:
            print(f"Error during ML-KEM encapsulation: {e}", file=sys.stderr)
            raise RuntimeError("ML-KEM encapsulation failed") from e

    def decapsulate(self, sk: bytes, ciphertext: bytes) -> bytes | None:
        """
        Decapsulates a shared secret using the recipient's private key (dk).
        The underlying Kyber implementation includes the implicit IND-CCA2 verification check.

        Args:
            sk (bytes): The recipient's decapsulation key (dk).
            ciphertext (bytes): The received KEM ciphertext.

        Returns:
            bytes | None: The recovered shared secret (ss) if successful and valid, otherwise None.
        """
        # Input validation checks
        if len(sk) != SK_BYTES:
            print(f"Error [ML-KEM Decaps]: Invalid secret key length.", file=sys.stderr)
            return None
        if len(ciphertext) != CT_BYTES:
            print(f"Error [ML-KEM Decaps]: Invalid ciphertext length.", file=sys.stderr)
            return None
        try:
            # decaps(dk, ct) returns 'key' (shared secret)
            ss = self.kyber.decaps(sk, ciphertext)

            # A correct Kyber implementation performs the CCA verification internally.
            if ss is None:
                # If decaps returns None, it generally signifies a failure.
                print("ML-KEM decapsulation failed: Ciphertext verification unsuccessful.", file=sys.stderr)
                return None

            if len(ss) != SS_BYTES:
                # Sanity check against expected size
                raise ValueError("ML-KEM decaps returned shared secret of unexpected length.")

            return ss
        except ValueError:
            # Captures explicit failure from the underlying library (e.g., CCA check failed)
            print("ML-KEM decapsulation failed: Ciphertext verification unsuccessful (ValueError).", file=sys.stderr)
            return None
        except Exception as e:
            print(f"Unexpected error during ML-KEM decapsulation: {e}", file=sys.stderr)
            return None