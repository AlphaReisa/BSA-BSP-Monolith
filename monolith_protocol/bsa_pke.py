# Copyright (c) 2025 Asier Bastos
# Licensed under the MIT License - see LICENSE file for details.

import hashlib
import hmac  # For constant-time comparison
import os
import sys
from typing import Tuple

import numpy as np

from .pke_interface import PKEInterface

# Attempt C++ core import for BSA functionality
try:
    from ntt_core import ntt_bridge

    _NTT_AVAILABLE = True
except ImportError:
    _NTT_AVAILABLE = False
except Exception:
    _NTT_AVAILABLE = False

# --- SHAKE availability check ---
try:
    from Crypto.Hash import SHAKE256

    _SHAKE_CONSTRUCTOR = SHAKE256.new
    _SHAKE_AVAILABLE = True
except ImportError:
    try:
        _SHAKE_CONSTRUCTOR = hashlib.shake_256
        _SHAKE_AVAILABLE = True
    except AttributeError:
        _SHAKE_CONSTRUCTOR = None
        _SHAKE_AVAILABLE = False


# --- Custom SHAKE reader class ---
class HashlibShakeReader:
    """Adapter class to provide a consistent .read(length) interface for XOF objects."""

    def __init__(self, seed: bytes):
        if _SHAKE_CONSTRUCTOR is None:
            raise RuntimeError("SHAKE constructor is not available.")
        self.shake = _SHAKE_CONSTRUCTOR(seed)

    def read(self, length: int) -> bytes:
        """Reads 'length' bytes from the SHAKE XOF."""
        # Handles interface inconsistency between hashlib (.digest) and others (.read)
        try:
            return self.shake.read(length)
        except AttributeError:
            return self.shake.digest(length)


# --- BSA Specific Parameters ---
_BSA_DEGREE = 2048
_BSA_Q = 12289
_BSA_PSI_ROOT = 1331
_BSA_K_TEMPORAL = 16  # Hamming weight for sparse polynomials
_BSA_SHARED_SECRET_BITS = 256
_BSA_DTYPE = np.int64
_BSA_SYMMETRIC_KEY_BYTES = _BSA_SHARED_SECRET_BITS // 8
_BSA_FO_SEED_BYTES = 32  # Seed 'm' length for FO-like transform


class BSA_PKE(PKEInterface):
    """
    BSA public key encryption implementing a Ring-LWE KEM with the structure required for IND-CCA2 security.
    """

    def __init__(self, seed_obj: np.random.Generator):
        """Initializes the BSA PKE engine and NTT core."""
        if not _NTT_AVAILABLE: raise RuntimeError("BSA_PKE requires compiled ntt_core module.")
        if not _SHAKE_AVAILABLE: raise RuntimeError("BSA_PKE requires SHAKE implementation (hashlib or Crypto.Hash).")

        self.N = _BSA_DEGREE
        self.Q = _BSA_Q
        self.K_TEMPORAL = _BSA_K_TEMPORAL
        self.SS_BITS = _BSA_SHARED_SECRET_BITS
        self.SS_BYTES = self.SS_BITS // 8
        self.DTYPE_COMPAT = _BSA_DTYPE
        self.BYTES_PER_COEFF = np.dtype(self.DTYPE_COMPAT).itemsize
        self.BYTES_PER_POLY = self.N * self.BYTES_PER_COEFF
        self.RNG = seed_obj

        try:
            self.ntt = ntt_bridge.NttWrapper(n=self.N, q=self.Q, psi=_BSA_PSI_ROOT)
        except Exception as e:
            raise RuntimeError(f"Fatal error initializing C++ NTT core for BSA: {e}") from e

    # --- Internal cryptographic primitives ---
    def _generate_secret(self) -> np.ndarray:
        """Generates a secret polynomial with coefficients in {-1, 0, 1}."""
        return self.RNG.choice([-1, 0, 1], size=self.N).astype(self.DTYPE_COMPAT)

    def _generate_noise(self) -> np.ndarray:
        """Generates noise polynomial (for key generation) from {-1, 0, 1}."""
        return self.RNG.choice([-1, 0, 1], size=self.N).astype(self.DTYPE_COMPAT)

    def _get_shake_instance(self, seed: bytes):
        """Helper to instantiate SHAKE256 using the consistent adapter class."""
        return HashlibShakeReader(seed)

    def _sample_poly_ternary_shake(self, seed: bytes) -> np.ndarray:
        """Samples ternary polynomial {-1, 0, 1} deterministically via SHAKE256 and rejection."""
        poly = np.zeros(self.N, dtype=self.DTYPE_COMPAT)
        shake = self._get_shake_instance(seed)
        bytes_needed_estimate = int(self.N * 1.1)
        random_bytes = bytearray(shake.read(bytes_needed_estimate))

        byte_idx = 0
        coeffs_set = 0
        threshold1 = 80
        threshold2 = 160
        threshold3 = 240

        while coeffs_set < self.N:
            if byte_idx >= len(random_bytes):
                more_bytes = shake.read(self.N // 2 or 128)
                if not more_bytes: raise RuntimeError("SHAKE exhausted prematurely")
                random_bytes.extend(more_bytes)

            byte = random_bytes[byte_idx]
            byte_idx += 1
            if byte < threshold1:
                poly[coeffs_set] = -1
                coeffs_set += 1
            elif byte < threshold2:
                poly[coeffs_set] = 0
                coeffs_set += 1
            elif byte < threshold3:
                poly[coeffs_set] = 1
                coeffs_set += 1

        return poly

    def _sample_poly_sparse_shake(self, seed: bytes) -> np.ndarray:
        """
        Samples a sparse polynomial with K_TEMPORAL coefficients in {-1, 1}
        deterministically from seed using SHAKE256 and rejection sampling for indices.
        """
        poly = np.zeros(self.N, dtype=self.DTYPE_COMPAT)
        shake = self._get_shake_instance(seed)

        # --- Sample K unique indices using Rejection Sampling ---
        indices = set()
        indices_list = []
        bytes_per_index_sample = 2
        max_val_sampled = 1 << 16
        rejection_rate_est = max_val_sampled / self.N if self.N > 0 else 1
        bytes_needed_indices_est = int(self.K_TEMPORAL * bytes_per_index_sample * rejection_rate_est * 1.2) + 20
        random_bytes_indices = bytearray(shake.read(bytes_needed_indices_est))
        byte_idx_indices = 0

        while len(indices) < self.K_TEMPORAL:
            if byte_idx_indices + bytes_per_index_sample > len(random_bytes_indices):
                more_bytes = shake.read(self.K_TEMPORAL * bytes_per_index_sample or 128)
                if not more_bytes: raise RuntimeError("SHAKE exhausted prematurely (sparse indices)")
                random_bytes_indices.extend(more_bytes)

            idx_val_bytes = random_bytes_indices[byte_idx_indices: byte_idx_indices + bytes_per_index_sample]
            idx_val = int.from_bytes(idx_val_bytes, 'little')
            byte_idx_indices += bytes_per_index_sample

            if idx_val < self.N:
                if idx_val not in indices:
                    indices.add(idx_val)
                    indices_list.append(idx_val)

        # --- Assign K signs using subsequent SHAKE output ---
        sign_bits_needed = self.K_TEMPORAL
        sign_bytes_needed = (sign_bits_needed + 7) // 8
        random_bytes_signs = shake.read(sign_bytes_needed)
        if len(random_bytes_signs) < sign_bytes_needed: raise RuntimeError("SHAKE exhausted prematurely (sparse signs)")
        sign_bit_idx = 0
        for idx in indices_list:
            byte_val = random_bytes_signs[sign_bit_idx // 8]
            bit = (byte_val >> (sign_bit_idx % 8)) & 1
            poly[idx] = -1 if bit == 1 else 1
            sign_bit_idx += 1
        return poly

    def _map_seed_to_poly_a(self, seed: bytes) -> np.ndarray:
        """Generates public polynomial 'a' deterministically from seed."""
        hash_val = int(hashlib.sha256(seed).hexdigest(), 16)
        temp_rng = np.random.default_rng(hash_val % (2 ** 32))
        return temp_rng.integers(-2, 3, size=self.N, dtype=self.DTYPE_COMPAT)

    # --- Polynomial arithmetic wrappers ---
    def _poly_mul(self, poly1: np.ndarray, poly2: np.ndarray) -> np.ndarray:
        """Wrapper for C++ NTT multiplication."""
        try:
            p1_list = np.asarray(poly1, dtype=self.DTYPE_COMPAT).tolist()
            p2_list = np.asarray(poly2, dtype=self.DTYPE_COMPAT).tolist()
            res = self.ntt.poly_mul(p1_list, p2_list)
            return np.array(res, dtype=self.DTYPE_COMPAT)
        except RuntimeError as e:
            raise RuntimeError(f"C++ poly_mul failed: {e}") from e

    def _poly_add(self, poly1: np.ndarray, poly2: np.ndarray) -> np.ndarray:
        """Polynomial addition mod Q (NumPy)."""
        p1_r = np.zeros(self.N, dtype=self.DTYPE_COMPAT)
        l1 = min(self.N, len(poly1))
        p1_r[:l1] = poly1[:l1]
        p2_r = np.zeros(self.N, dtype=self.DTYPE_COMPAT)
        l2 = min(self.N, len(poly2))
        p2_r[:l2] = poly2[:l2]
        return (p1_r + p2_r) % self.Q

    def _poly_sub(self, poly1: np.ndarray, poly2: np.ndarray) -> np.ndarray:
        """Polynomial subtraction mod Q (NumPy)."""
        p1_r = np.zeros(self.N, dtype=self.DTYPE_COMPAT)
        l1 = min(self.N, len(poly1))
        p1_r[:l1] = poly1[:l1]
        p2_r = np.zeros(self.N, dtype=self.DTYPE_COMPAT)
        l2 = min(self.N, len(poly2))
        p2_r[:l2] = poly2[:l2]
        return (p1_r - p2_r) % self.Q

    # --- Serialization Helpers  ---
    def _serialize_pk(self, pk: Tuple[np.ndarray, np.ndarray]) -> bytes:
        a, t = pk
        return a.tobytes() + t.tobytes()

    def _deserialize_pk(self, pk_bytes: bytes) -> Tuple[np.ndarray, np.ndarray]:
        bp = self.BYTES_PER_POLY
        if len(pk_bytes) != 2 * bp: raise ValueError("Invalid pk length")
        a = np.frombuffer(pk_bytes[:bp], dtype=self.DTYPE_COMPAT)
        t = np.frombuffer(pk_bytes[bp:], dtype=self.DTYPE_COMPAT)
        return a, t

    def _serialize_sk(self, sk: np.ndarray) -> bytes:
        return sk.tobytes()

    def _deserialize_sk(self, sk_bytes: bytes) -> np.ndarray:
        if len(sk_bytes) != self.BYTES_PER_POLY: raise ValueError("Invalid sk length")
        return np.frombuffer(sk_bytes, dtype=self.DTYPE_COMPAT)

    def _serialize_ct(self, ct: Tuple[np.ndarray, np.ndarray]) -> bytes:
        u, v = ct
        return u.tobytes() + v.tobytes()

    def _deserialize_ct(self, ct_bytes: bytes) -> Tuple[np.ndarray, np.ndarray]:
        bp = self.BYTES_PER_POLY
        if len(ct_bytes) != 2 * bp: raise ValueError("Invalid ct length")
        u = np.frombuffer(ct_bytes[:bp], dtype=self.DTYPE_COMPAT)
        v = np.frombuffer(ct_bytes[bp:], dtype=self.DTYPE_COMPAT)
        return u, v

    # --- PKEInterface implementation  ---
    def generate_keys(self) -> Tuple[bytes, bytes]:
        """Generates BSA key pair."""
        a_seed = f"BSA_A_SEED_{self.N}_{self.Q}".encode()
        a = self._map_seed_to_poly_a(a_seed)
        s = self._generate_secret()
        e = self._generate_noise()
        t = self._poly_add(self._poly_mul(a, s), e)
        pk_bytes = self._serialize_pk((a, t))
        sk_bytes = self._serialize_sk(s)
        return pk_bytes, sk_bytes

    def encapsulate(self, pk_bytes: bytes) -> Tuple[bytes, bytes]:
        """Encapsulates a shared secret using BSA KEM mode (CCA2 structure)."""
        try:
            pk = self._deserialize_pk(pk_bytes)
            public_a, public_t = pk

            m_seed = os.urandom(_BSA_FO_SEED_BYTES)
            shared_secret = hashlib.sha3_256(m_seed).digest()
            if len(shared_secret) != self.SS_BYTES: raise RuntimeError("Hash G length mismatch")

            h_input = pk_bytes + m_seed
            rho = hashlib.sha3_512(h_input).digest()

            r_seed = hashlib.sha3_512(rho + b'\x00').digest()
            e1_seed = hashlib.sha3_512(rho + b'\x01').digest()
            e2_seed = hashlib.sha3_512(rho + b'\x02').digest()
            r = self._sample_poly_sparse_shake(r_seed)
            e1 = self._sample_poly_sparse_shake(e1_seed)
            e2 = self._sample_poly_sparse_shake(e2_seed)

            m_bits = np.unpackbits(np.frombuffer(m_seed, dtype=np.uint8))
            if len(m_bits) > self.N: raise ValueError("FO seed m too long")
            message_poly_m = np.zeros(self.N, dtype=self.DTYPE_COMPAT)
            message_poly_m[:len(m_bits)] = m_bits

            u = self._poly_add(self._poly_mul(public_a, r), e1)
            M_encoded = (message_poly_m * (self.Q // 2)) % self.Q
            v_temp = self._poly_add(self._poly_mul(public_t, r), e2)
            v = self._poly_add(v_temp, M_encoded)

            ciphertext_bytes = self._serialize_ct((u, v))
            return ciphertext_bytes, shared_secret

        except Exception as e:
            print(f"Error during BSA encapsulate (CCA2 variant): {e}", file=sys.stderr)
            raise RuntimeError("BSA Encapsulation failed") from e

    def decapsulate(self, sk_bytes: bytes, ciphertext_bytes: bytes, pk_bytes: bytes) -> bytes | None:
        """
        Decapsulates a shared secret using BSA KEM mode with re-encryption check.
        """
        try:
            # Deserialize inputs
            sk = self._deserialize_sk(sk_bytes)
            u, v = self._deserialize_ct(ciphertext_bytes)  # Received Ciphertext
            pk = self._deserialize_pk(pk_bytes)  # Public Key for check
            public_a, public_t = pk

            # --- Tentative Decryption -> m_seed_dec ---
            u_s = self._poly_mul(u, sk)
            M_prime_with_noise = self._poly_sub(v, u_s)
            M_prime_centered = np.where(M_prime_with_noise > self.Q / 2, M_prime_with_noise - self.Q,
                                        M_prime_with_noise)
            scaling_factor = self.Q // 2
            decrypted_M_poly = np.rint(M_prime_centered.astype(float) / scaling_factor).astype(np.int64)
            message_poly_dec = (decrypted_M_poly % 2).astype(int)

            m_bits_dec = message_poly_dec[:_BSA_FO_SEED_BYTES * 8].astype(np.uint8)
            if len(m_bits_dec) != _BSA_FO_SEED_BYTES * 8: return None  # Invalid recovery
            m_seed_dec = np.packbits(m_bits_dec).tobytes()

            # --- Re-derive ss', rho', r', e1', e2' ---
            shared_secret_dec = hashlib.sha3_256(m_seed_dec).digest()
            if len(shared_secret_dec) != self.SS_BYTES: return None  # Internal error

            h_input_re = pk_bytes + m_seed_dec
            rho_re = hashlib.sha3_512(h_input_re).digest()

            r_seed_re = hashlib.sha3_512(rho_re + b'\x00').digest()
            e1_seed_re = hashlib.sha3_512(rho_re + b'\x01').digest()
            e2_seed_re = hashlib.sha3_512(rho_re + b'\x02').digest()

            r_re = self._sample_poly_sparse_shake(r_seed_re)
            e1_re = self._sample_poly_sparse_shake(e1_seed_re)
            e2_re = self._sample_poly_sparse_shake(e2_seed_re)

            # --- Re-Encrypt m_seed_dec -> (u', v') ---
            u_re = self._poly_add(self._poly_mul(public_a, r_re), e1_re)
            M_encoded_re = (message_poly_dec * (self.Q // 2)) % self.Q
            v_temp_re = self._poly_add(self._poly_mul(public_t, r_re), e2_re)
            v_re = self._poly_add(v_temp_re, M_encoded_re)

            # --- Compare Ciphertexts (using safer comparison) ---
            re_ciphertext_bytes = self._serialize_ct((u_re, v_re))
            match = hmac.compare_digest(ciphertext_bytes, re_ciphertext_bytes)

            # --- Return secret ONLY if match ---
            if match:
                return shared_secret_dec
            else:
                # CCA check failed: invalid ciphertext
                print("Decapsulation error: CCA check failed (re-encryption mismatch). Ciphertext rejected.",
                      file=sys.stderr)
                return None

        except ValueError as e:  # Catch deserialization/format errors
            print(f"Error during BSA decapsulate (invalid input format?): {e}", file=sys.stderr)
            return None
        except Exception as e:  # Catch other runtime errors
            print(f"Unexpected error during BSA decapsulate: {e}", file=sys.stderr)
            return None
