# BSA/BSP-Monolith: A Post-Quantum hybrid encryption protocol suite

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python Version](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/)
[![Code Language](https://img.shields.io/badge/NTT%20Core-C%2B%2B17%20%26%20Cython-blue.svg)](https://isocpp.org/)
![Post-Quantum](https://img.shields.io/badge/Security%20basis-Post--Quantum%20(PQC)-red)

## Executive summary

**BSA/BSP-Monolith** embodies a robust implementation of the **KEM-DEM hybrid encryption paradigm**, meticulously
engineered for post-quantum secure data transport and synchronization. This suite distinctively offers selectable
Post-Quantum Cryptography (PQC) Key Encapsulation Mechanisms (KEMs), seamlessly integrated with the industry-standard *
*AES-GCM** Data Encapsulation Mechanism (DEM). It provides a high-performance platform suitable for research,
benchmarking, and demonstrating quantum-resistant cryptographic principles in practical application scenarios like
secure cloud storage synchronization.

The suite features two KEM options:

1. **BSA (Bastos Security Algorithm):** A bespoke **Ring-LWE PKE/KEM implementation**, drawing cryptographic inspiration
   from CRYSTALS-Kyber but employing a specific parameter set (`N=2048`, `Q=12289`, sparse ternary noise sampling).
   Performance is significantly accelerated via a custom C++/Cython **Number Theoretic Transform (NTT)** core, tailored
   for arithmetic in the $\mathbb{Z}_q[x] / (x^N + 1)$ ring. *This component primarily serves as a research vehicle for
   exploring custom PQC implementations and performance tuning.*
2. **BSP (Bastos Standard Protocol):** Directly incorporates the official **NIST PQC standard, ML-KEM (Kyber)**,
   specifically targeting `ML-KEM-1024` (NIST Level 5 security) through the `kyber-py` library. This option represents
   the community-vetted, standards-compliant approach, inheriting its security properties.

---

## Cryptographic architecture

The Monolith protocol suite is founded upon the **KEM-DEM construction**, a widely adopted hybrid encryption strategy
that optimally combines the key establishment strengths of asymmetric cryptography with the high throughput of symmetric
encryption.

### KEM-DEM paradigm rationale

Asymmetric primitives (PQC KEMs) are indispensable for establishing shared secrets over untrusted channels. However,
their computational overhead makes them unsuitable for encrypting large volumes of data directly. Conversely, symmetric
ciphers (AES) offer exceptional performance for bulk encryption but necessitate a securely pre-shared secret key. The
KEM-DEM paradigm elegantly synergizes these approaches:

1. **Encapsulation (sender):**
    * Invokes the chosen PQC KEM (`BSA` or `BSP`) with the recipient's public key (`pk_pqc`) to generate a
      quantum-resistant shared secret (`ss`) and its corresponding encapsulation ciphertext (`ct_key`). Formally:
      `(ct_key, ss) <- KEM.Encaps(pk_pqc)`.
    * Derives a symmetric key (`k_sym`) from `ss` using a secure Key Derivation Function (KDF). *This implementation
      correctly uses **HKDF (RFC 5869)** with a protocol-specific context string.* `k_sym := KDF(ss)`.
    * Encrypts the bulk data payload under `k_sym` using the DEM (AES-GCM), yielding the authenticated ciphertext
      `ct_data`. `ct_data := DEM.Encrypt(k_sym, data)`.
    * Transmits both `ct_data` (large) and `ct_key` (small) to the recipient via an untrusted channel.
2. **Decapsulation (recipient):**
    * Receives `ct_data` and `ct_key`.
    * Uses their private PQC key (`sk_pqc`) to decapsulate `ct_key`, recovering the shared secret (`ss`).
      `ss := KEM.Decaps(sk_pqc, ct_key, pk_pqc)`. This operation **must** provide IND-CCA2 security. Failure (e.g.,
      invalid `ct_key`) results in `None`.
    * Deterministically derives the identical symmetric key using the same KDF. `k_sym := KDF(ss)`.
    * Decrypts `ct_data` using `k_sym`. AES-GCM intrinsically performs integrity and authenticity verification via the
      MAC tag. `data := DEM.Decrypt(k_sym, ct_data)`. Failure (e.g., invalid tag) results in `None`.

---

### Post-Quantum KEM details

#### BSA (custom Ring-LWE variant)

* **Mathematical foundation:** Based on the hardness of the Module Learning With Errors (MLWE) problem over the
  cyclotomic polynomial ring $\mathcal{R}_q = \mathbb{Z}_q[x] / (x^N + 1)$.
* **Parameter justification:**
    * `N = 2048`: Ring dimension, enabling efficient NTT computation.
    * `Q = 12289`: Coefficient modulus, a prime $q \equiv 1 \pmod{2N}$ suitable for NTT.
    * `Noise Distribution`: Samples secret/noise polynomials sparsely from $\{-1, 1\}$ or ternarially $\{-1, 0, 1\}$.
      This deviates from Kyber's Centered Binomial Distribution (CBD), offering simpler sampling logic but requiring
      dedicated analysis.
* **NTT Core:** Employs a bespoke C++ implementation of the negacyclic Number Theoretic Transform (NTT). Utilizes an
  iterative Cooley-Tukey (DIT) algorithm with precomputed roots, exposed to Python via Cython for performance.
* **Security posture:** Lacks formal security proofs for this specific parameter set. **Crucially, while it implements
  the *logical structure* of an IND-CCA2 re-encryption check (as in Fujisaki-Okamoto), the implementation itself (
  Python/NumPy) is NOT constant-time and remains vulnerable to side-channel attacks.** Primarily useful for
  demonstrating NTT integration and the CCA2 structure.

#### BSP (Standard ML-KEM/Kyber integration)

* **Mathematical foundation:** Implements **CRYSTALS-Kyber**, the algorithm selected by NIST for standardization as *
  *ML-KEM** (FIPS 203). Leverages MLWE hardness for IND-CCA2 security.
* **Implementation source:** Relies on the external `kyber-py` library. The security of the BSP component is therefore *
  *entirely dependent** on the correctness and side-channel resistance of that library.
* **Security:** Targets **NIST PQC security level 5** (via `ML-KEM-1024`), providing security strength considered robust
  against both classical and known quantum cryptanalytic techniques.

---

### Data encapsulation mechanism (DEM) details

* **Algorithm:** **AES-256-GCM**. Leverages the `cryptography` Python library, a widely trusted package.
* **Mode:** Galois/Counter mode (GCM) is an **Authenticated Encryption with Associated Data (AEAD)** mode. It provides
  both **Confidentiality** (IND-CPA) and **Integrity/Authenticity** (INT-CTXT) via an integrated MAC tag.
* **Performance:** GCM is highly parallelizable and benefits from hardware acceleration (AES-NI) on modern CPUs.
* **Nonce management:** A unique 12-byte (96-bit) nonce is generated for each encryption using the system's CSPRNG (
  `os.urandom`), which is essential for GCM's security.

---

## Protocol application: Monolith-Sync

The `MonolithProtocol` class orchestrates the KEM-DEM primitives to implement the Monolith-Sync scenario: securely
synchronizing data between two trusted devices (e.g., a user's laptop and phone) using an untrusted intermediary (e.g.,
cloud storage).

**Conceptual workflow:**

1. **Initialization & pairing:** Each device generates a long-term PQC key pair (`BSA` or `BSP`). Devices must securely
   exchange public keys via an authenticated out-of-band channel (e.g., QR code scanning). *The demo simulates this via
   dictionary sharing.*
2. **Encryption and upload (device A -> device B):**
    * Device A retrieves device B's public PQC key (`pk_B`).
    * Device A performs KEM encapsulation using `pk_B`, yielding a shared secret (`ss`) and KEM ciphertext (`ct_key`).
    * Device A derives an AES key (`k_aes`) from `ss` via HKDF.
    * Device A encrypts the payload (`file.data`) with `k_aes` using AES-GCM, obtaining `ct_data`.
    * Device A uploads both `ct_data` and `ct_key` to the untrusted cloud.
3. **Download and decryption (device B):**
    * Device B retrieves `ct_data` and `ct_key`.
    * Device B uses its private PQC key (`sk_B`) to perform KEM decapsulation on `ct_key` (and `pk_B` if using BSA) to
      recover `ss`. If this fails (e.g., CCA2 check mismatch), the process aborts.
    * Device B derives the identical `k_aes` from `ss` via HKDF.
    * Device B decrypts `ct_data` using `k_aes`. AES-GCM automatically verifies integrity. If this fails, the process
      aborts.
    * Device B obtains the original `file.data`.

**Selectable KEM backend:** The `MonolithProtocol` is architected around the `PKEInterface`, facilitating runtime
selection and comparison between the custom `BSA_PKE` and the standard `BSP_PKE`.

**Explicit pairing model:** While simplified, the code structure explicitly includes device addition and pairing steps,
highlighting the requirement for managing device trust.

**Optimized BSA core:** The `BSA_PKE` variant distinctly integrates a custom-built, performance-oriented C++/Cython
backend for the core polynomial arithmetic (NTT).

---

## Project structure

```text
bsa-bsp-monolith/
├── .gitignore              # Git ignore patterns
├── LICENSE                 # MIT License text
├── README.md               # This documentation file
├── requirements.txt        # Python package dependencies
├── setup.py                # Build script for the C++/Cython extension (for BSA)
├── ntt_core/               # C++ NTT source and Cython bridge directory
│   ├── __init__.py         # Makes ntt_core a package
│   ├── ntt_algebra.h       # Header file for the NttAlgebra C++ class
│   ├── ntt_algebra.cpp     # Implementation file for the NttAlgebra C++ class
│   └── ntt_bridge.pyx      # Cython bridge code
└── monolith_protocol/      # Main Python package for the protocol logic
│   ├── __init__.py         # Package indicator, exports classes
│   ├── pke_interface.py    # Abstract base class for PKE/KEM
│   ├── bsa_pke.py          # BSA_PKE implementation
│   ├── bsp_pke.py          # BSP_PKE implementation (using kyber-py)
│   ├── symmetric.py        # SymmetricCipher class (AES-GCM wrapper)
│   └── monolith.py         # MonolithProtocol orchestrator class
└── run_demo.py             # Executable script to run the demonstration

```

---

## Compatibility and dependencies

This protocol suite has been successfully tested and confirmed to compile and run using the following environment
combinations:

* **Primary Tested Environment (Stable):** Python 3.10.x (with NumPy 1.26.4 or 2.2.6).
* **Maximum Tested Environment (Latest):** Python 3.14.x (with NumPy 2.3.4).
* **Compatibility Range:** Guaranteed functional compatibility from Python 3.10 up to 3.14.

## Key Dependencies

| Component        | Minimum version | Purpose                                                   |
|:-----------------|:----------------|:----------------------------------------------------------|
| **NumPy**        | `>= 2.2.6`      | Required for all polynomial arithmetic and data handling. |
| **Cython**       | `>= 3.1.6`      | Necessary for compiling the BSA C++ core.                 |
| **kyber-py**     | `>= 1.0.1`      | BSP standard KEM implementation.                          |
| **cryptography** | `>= 46.0.3`     | AES-GCM and robust KDF operations.                        |

## Installation guide

1. **Prerequisites:**
    * Python (>= 3.10 (**3.14** recommended)) with `pip` and `venv`.
    * A C++17 compliant compiler (GCC, Clang, MSVC) - **Only if compiling the BSA component.**

2. **Clone:**
   ```bash
   git clone https://github.com/AlphaReisa/BSA-BSP-Monolith
   cd bsa-bsp-monolith
   ```

3. **Setup environment:**
   ```bash
   python -m venv .venv
   # Activate: source .venv/bin/activate (Linux/macOS) || .venv\Scripts\activate (Windows)
   ```

4. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

5. **(Optional - for BSA)** **Compile C++ core:**
   ```bash
   python setup.py build_ext --inplace
   ```
   *Troubleshooting:* Ensure your compiler is correctly installed and configured. Check Cython and compiler error
   messages if this step fails. Without this, only the `bsp` option will work.

---

## Running the demonstration

The `run_demo.py` script showcases the protocol's functionality. Use the `--kem` flag to choose the underlying PQC KEM.
**Command line usage:**

```bash
python run_demo.py --kem <choice>
```

**Arguments:**

* `--kem {bsa,bsp}`: **(Required)** Selects the KEM engine:
    * `bsa`: Utilizes the custom `BSA_PKE` implementation (requires successful C++ compilation).
    * `bsp`: Utilizes the standard `BSP_PKE` implementation based on `kyber-py`.

```bash
# Execute using the standard Kyber implementation (BSP)
python run_demo.py --kem bsp
```

```bash
# Execute using the custom BSA implementation (requires C++ compilation)
python run_demo.py --kem bsa
```

The script simulates the end-to-end workflow: creating keys for two devices, pairing them, encrypting sample data on one
device for the other, storing artifacts in a mock cloud (Python dictionary), retrieving artifacts on the second device,
performing decryption, and finally verifying the integrity and correctness of the recovered data against the original.
Performance timings for key cryptographic operations are reported.


---

## Performance considerations

* **DEM (AES-GCM):** Performance is typically dominated by memory bandwidth and hardware AES acceleration (AES-NI).
  Expect very high throughput (hundreds of MB/s to GB/s).
* **KEM (BSA vs. BSP):** These operations are performed once per key establishment/data transfer and act on small
  inputs (public keys, small ciphertexts).
    * **BSA:** Performance is directly tied to the efficiency of the C++ NTT core and the overhead of the Cython bridge.
      Expected to be in the low millisecond range for key generation, encapsulation, and decapsulation on modern CPUs.
      Potential for further optimization via AVX instructions or multi-threading within the C++ core.
    * **BSP (Kyber):** Performance is dictated by the `kyber-py` library and its underlying C implementation. Highly
      optimized Kyber implementations (like those submitted to NIST) achieve similar low-millisecond timings.
* **Overall protocol:** The hybrid KEM-DEM structure ensures that the performance bottleneck for large data transfers is
  the highly optimized symmetric cipher (AES), making the overall protocol practical even with the added cost of PQC key
  exchange.

---

## Security analysis and future directions

* **BSA component security:**

    * **Side-Channel vulnerability:** **CRITICAL:** The current Python logic and C++ NTT core are not constant-time.
      They are vulnerable to side-channel attacks (e.g., timing) which could leak secret key information. Achieving
      constant-time execution requires meticulous low-level C/assembly implementation.
    * **IND-CCA2 security:** The BSA_PKE.decapsulate implements the logical structure of a re-encryption check. However,
      the check itself (Python/NumPy arithmetic and hmac.compare_digest) is not guaranteed constant-time, which defeats
      the security goal against sophisticated timing attacks.
    * **Parameter analysis:** The custom BSA parameters (N=2048, Q=12289, sparse ternary noise, sampling methods)
      require dedicated cryptanalysis to assess their concrete security level against attacks like BKZ.

* **BSP component security:** Inherits the claimed IND-CCA2 security of standard ML-KEM, contingent on the kyber-py
  library being a correct and secure implementation.
* **KDF robustness:** The use of HKDF (RFC 5869) with a protocol-specific context string (info) is a robust practice for
  key derivation and domain separation.
* **Error handling and resilience:** Further hardening could distinguish between expected failures (tampering) and
  unexpected internal errors.
* **Pairing security:** The simulated pairing is insecure. Real-world deployment necessitates a secure, authenticated
  pairing protocol resistant to Man-in-the-Middle (MitM) attacks (e.g., SPAKE2, QR code verification).
* **Advanced features:** Consider extensions like perfect forward secrecy (using ephemeral KEM keys per session), key
  rotation mechanisms, or integration with identity management systems.

---

## Citation / Acknowledgment

This protocol implementation suite is referred to as **BSA/BSP-Monolith**. If you utilize this code, its design
patterns, or concepts derived from it within your research, projects, or publications, acknowledging the name "
BSA/BSP-Monolith" and crediting the author (**Asier Bastos**) is greatly appreciated. While the MIT license legally
mandates only the preservation of the copyright notice and license text, citing the protocol name fosters clarity and
aids in tracking the impact and evolution of this work within the community.


---

## License

This project is distributed under the terms of the **MIT License**. Please see the accompanying `LICENSE` file for the
full text.

**Copyright (c) 2025 Asier Bastos**
