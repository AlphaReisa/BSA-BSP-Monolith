// Copyright (c) 2025 Asier Bastos
// Licensed under the MIT License - see LICENSE file for details.

#include "ntt_algebra.h"
#include <cmath>
#include <stdexcept>
#include <vector>
#include <limits> // Required for numeric_limits if used, though not strictly needed now

// --- Platform-Specific 128-bit integer yype definition ---
// Define a type alias for 128-bit integers, crucial for intermediate
// products in modular arithmetic to prevent overflow. This leverages
// compiler-specific extensions where available.
#if (defined(__GNUC__) || defined(__clang__)) && defined(__x86_64__)
    typedef __int128_t int128; // Standard type for GCC/Clang on 64-bit platforms
    #define HAS_128_BIT_TYPE 1
#else
    // Fallback for compilers like MSVC or other architectures.
    // Operations relying on 128-bit intermediates will use standard long long,
    // introducing potential overflow vulnerabilities if products exceed 2^63-1.
    typedef long long int128;
    #define HAS_128_BIT_TYPE 0
#endif

// --- Internal helper: wide multiplication ---
/**
 * @brief Performs 64-bit x 64-bit -> 128-bit multiplication if supported.
 * Returns the full 128-bit product on GCC/Clang or the potentially truncated
 * 64-bit product on other compilers (e.g., MSVC without intrinsics).
 * @param a First 64-bit signed operand.
 * @param b Second 64-bit signed operand.
 * @return The product as a (potentially emulated) 128-bit integer or truncated 64-bit integer.
 */
static inline int128 internal_wide_multiply(long long a, long long b) {
#if HAS_128_BIT_TYPE
    // Utilize the native 128-bit integer type for the full product.
    return (static_cast<int128>(a) * static_cast<int128>(b));
#else
    // Fallback: Standard 64-bit multiplication.
    // WARNING: Prone to overflow if |a * b| >= 2^63. This is a significant
    // security and correctness risk in cryptographic contexts relying on large intermediates.
    // Production code on MSVC would require compiler intrinsics (_mul128).
    return (a * b);
#endif
}

// --- Constant-Time modular arithmetic primitives ---

/**
 * @brief Reduces 'value' modulo Q to the canonical range [0, Q-1].
 * Implements constant-time correction for negative results of the '%' operator.
 * @param value The integer value to reduce.
 * @return value mod Q, guaranteed to be in [0, Q-1].
 * @warning The underlying C++ '%' operator itself is NOT guaranteed to be
 * constant-time across all platforms/inputs. For robust side-channel
 * resistance, replace with Montgomery or Barrett reduction.
 */
long long NttAlgebra::reduce_mod_q(long long value) {
    // Standard C++ modulo. Result is in [-Q+1, Q-1].
    long long result = value % Q;

    // Constant-time conditional add: result += Q if result < 0.
    // 1. Get the sign bit: mask = (result < 0) ? -1 : 0;
    //    Arithmetic right shift propagates the sign bit across all bits.
    long long mask = result >> (sizeof(long long) * 8 - 1);
    // 2. Add Q only if the mask is -1 (all ones): (mask & Q) = Q if negative, 0 otherwise.
    result += (mask & Q);

    return result; // Result is now in [0, Q-1]
}


/**
 * @brief Computes (base^exp) mod Q using square-and-multiply with constant-time conditional updates.
 * @param base The base of the exponentiation.
 * @param exp The exponent.
 * @return (base^exp) mod Q.
 * @warning The loop condition `while (exp > 0)` leaks information about the
 * bit length of the exponent. A fully constant-time implementation
 * would require techniques like fixed-window exponentiation or Montgomery ladder.
 * The modular multiplications inside also rely on the security of `reduce_mod_q`.
 */
long long NttAlgebra::power(long long base, long long exp) {
    long long res = 1;
    base = reduce_mod_q(base); // Ensure base is initially reduced

    // Process bits of the exponent
    while (exp > 0) {
        // Constant-time check: mask = (exp % 2 == 1) ? -1 : 0;
        long long mask = -(exp & 1); // Get LSB and convert to mask

        // Conditionally multiply: res = (exp % 2 == 1) ? res * base : res;
        long long old_res = res;
        // Perform multiplication regardless of the condition
        res = reduce_mod_q(static_cast<long long>(internal_wide_multiply(res, base) % Q)); // Use wide multiply if possible, then reduce
        // Select the correct result using bitwise operations (simulates CMOV)
        res = (mask & res) | (~mask & old_res);
        // No extra reduction needed here if intermediate steps reduce correctly

        // Square the base: base = base * base
        base = reduce_mod_q(static_cast<long long>(internal_wide_multiply(base, base) % Q)); // Use wide multiply, then reduce
        exp >>= 1; // Right-shift exponent (equivalent to exp /= 2)
    }
    return res;
}

/**
 * @brief Computes modular multiplicative inverse a^-1 mod Q using Fermat's little theorem.
 * Assumes Q is prime and a is non-zero modulo Q.
 * @param a The value to invert.
 * @return a^-1 mod Q.
 * @throws std::invalid_argument If a is 0 mod Q.
 * @warning Inherits side-channel vulnerabilities from the `power` function.
 */
long long NttAlgebra::mod_inverse(long long a) {
    a = reduce_mod_q(a); // Ensure a is in [0, Q-1]
    if (a == 0) {
        // The inverse of 0 is undefined.
        throw std::invalid_argument("NttAlgebra Error: Cannot compute modular inverse of 0.");
    }
    // Compute a^(Q-2) mod Q
    return power(a, Q - 2);
}


// --- Constructor and precomputation Logic ---

/**
 * @brief Constructs the NttAlgebra object, validating parameters and precomputing tables.
 */
NttAlgebra::NttAlgebra(int n, int q, int psi) : N(n), Q(q) { // Initialize const members
    // Validate N: Must be a positive power of 2
    if (n <= 0 || (n & (n - 1)) != 0) {
        throw std::invalid_argument("NttAlgebra Error: N must be a positive power of 2.");
    }
    // Validate Q: Must be prime (implicitly assumed by Fermat's Little Theorem) and satisfy NTT condition
    if (q <= 1 || (q - 1) % (2 * n) != 0) {
        // A primality test is recommended for production code.
        throw std::invalid_argument("NttAlgebra Error: Q must be prime > 1 and satisfy Q = 1 (mod 2N).");
    }
    // Perform precomputations
    precompute_tables(n, q, psi);
}

/**
 * @brief Precomputes tables required for NTT and inverse NTT operations.
 * Calculates powers of roots (psi, omega), their inverses, the bit-reversal
 * permutation table, and the scaling factor N^-1 mod Q.
 */
void NttAlgebra::precompute_tables(int n, int q, int psi_root) {
    // Compute N^-1 mod Q
    N_inv = mod_inverse(N);
    // Sanity check: If N is a multiple of Q, inverse doesn't exist (unless N=1).
    if (N_inv == 0 && N > 1) {
         throw std::runtime_error("NttAlgebra Error: N is not invertible modulo Q. Check parameters.");
    }

    // Derive omega = psi^2 and compute inverses
    long long OMEGA_root = power(psi_root, 2);
    long long INV_PSI_root = mod_inverse(psi_root);
    long long INV_OMEGA_root = mod_inverse(OMEGA_root);

    // Allocate memory for tables
    psi_powers.resize(N);
    inv_psi_powers.resize(N);
    omega_powers.resize(N);
    inv_omega_powers.resize(N);
    rev_table.resize(N);

    // Calculate log2(N) needed for bit reversal
    int logN = 0;
    while ((1 << logN) < n) {
        logN++;
    }
    // Verify N is indeed power of 2
    if ((1 << logN) != n && n > 1) {
         throw std::logic_error("NttAlgebra Internal Error: N is not power of 2 during precomputation logN.");
    }

    // Populate tables
    for (int i = 0; i < N; ++i) {
        // Powers for negacyclic twiddling factors
        psi_powers[i] = power(psi_root, i);
        inv_psi_powers[i] = power(INV_PSI_root, i);
        // Powers for core NTT (omega = psi^2) - stored in natural order
        omega_powers[i] = power(OMEGA_root, i);
        inv_omega_powers[i] = power(INV_OMEGA_root, i);

        // Compute bit-reversed index for permutation table
        int i_rev = 0;
        int k = i;
        for (int j = 0; j < logN; ++j) {
            i_rev = (i_rev << 1) | (k & 1); // Append least significant bit of k
            k >>= 1;                       // Shift k right
        }
        rev_table[i] = i_rev;
    }
}

// --- Public polynomial operations ---

/**
 * @brief Computes polynomial addition (poly1 + poly2) mod Q.
 */
LongVec NttAlgebra::poly_add_ntt(const LongVec& poly1, const LongVec& poly2) {
    LongVec result(N); // Result polynomial has degree N-1 (represented by N coefficients)
    size_t len1 = poly1.size();
    size_t len2 = poly2.size();
    for (int i = 0; i < N; ++i) {
        // Handle potentially shorter input polynomials (implicit zero-padding)
        long long val1 = (i < len1) ? poly1[i] : 0;
        long long val2 = (i < len2) ? poly2[i] : 0;
        // Perform coefficient-wise addition and reduce using the safe reduction
        result[i] = reduce_mod_q(val1 + val2);
    }
    return result;
}

/**
 * @brief Computes negacyclic polynomial multiplication (poly1 * poly2) mod (x^N + 1, Q) using NTT.
 */
LongVec NttAlgebra::poly_mul_ntt(const LongVec& poly1, const LongVec& poly2) {
    // Basic degree check (optional performance optimization)
    if (poly1.size() > N || poly2.size() > N) {
         throw std::invalid_argument("NttAlgebra::poly_mul_ntt: Input polynomial degree exceeds N.");
    }
    // NTT-based multiplication steps:
    LongVec ntt1 = forward_ntt(poly1);       // Transform poly1 to NTT domain
    LongVec ntt2 = forward_ntt(poly2);       // Transform poly2 to NTT domain
    LongVec ntt_result = pointwise_mul(ntt1, ntt2); // Multiply component-wise in NTT domain
    return inverse_ntt(ntt_result);         // Transform result back to coefficient domain
}

// --- Core NTT implementation details ---

/**
 * @brief Performs element-wise multiplication in the NTT domain: result[i] = (poly1[i] * poly2[i]) mod Q.
 */
LongVec NttAlgebra::pointwise_mul(const LongVec& poly1_ntt, const LongVec& poly2_ntt) {
    LongVec result_ntt(N);
    for (int i = 0; i < N; ++i) {
        // Use wide multiplication to prevent intermediate overflow
        long long product_intermediate;
    #if HAS_128_BIT_TYPE
        int128 product_wide = internal_wide_multiply(poly1_ntt[i], poly2_ntt[i]);
        // Reduce the 128-bit product modulo Q (still relies on '%')
        product_intermediate = static_cast<long long>(product_wide % Q);
    #else
        // Fallback: Potential overflow vulnerability
        product_intermediate = poly1_ntt[i] * poly2_ntt[i];
        product_intermediate %= Q;
    #endif
        // Final reduction to ensure result is in [0, Q-1] using constant-time sign correction
        result_ntt[i] = reduce_mod_q(product_intermediate);
    }
    return result_ntt;
}

/**
 * @brief Applies the bit-reversal permutation to the polynomial coefficients in-place.
 */
void NttAlgebra::bit_reverse_permute(LongVec& poly) {
    for (int i = 0; i < N; ++i) {
        int i_rev = rev_table[i];
        // Swap only when i < i_rev to perform each swap exactly once
        if (i < i_rev) {
            std::swap(poly[i], poly[i_rev]);
        }
    }
}

/**
 * @brief Implements the core iterative Cooley-Tukey DIT butterfly operations.
 * Operates in-place on the bit-reversed polynomial 'poly'.
 * Uses the precomputed roots in 'roots_natural_order'.
 * Employs wide multiplication for intermediate products.
 * @warning Relies on `reduce_mod_q` which may not be fully constant-time due to '%'.
 */
void NttAlgebra::ntt_core(LongVec& poly, const LongVec& roots_natural_order) {
    // Iterate through NTT stages
    for (int len = 1; len < N; len <<= 1) { // len = 1, 2, 4, ..., N/2
        int root_distance = N / (2 * len); // Step size for accessing roots
        // Iterate through butterfly groups
        for (int i = 0; i < N; i += 2 * len) {
            // Perform butterflies within the group
            for (int j = 0; j < len; ++j) {
                long long W = roots_natural_order[j * root_distance]; // Twiddle factor W_n^k
                long long u = poly[i + j];                            // Upper input to butterfly
                long long v_operand = poly[i + j + len];              // Lower input to butterfly

                // Compute v = (v_operand * W) mod Q using wide multiply
                long long v_intermediate;
            #if HAS_128_BIT_TYPE
                int128 v_wide = internal_wide_multiply(v_operand, W);
                v_intermediate = static_cast<long long>(v_wide % Q);
            #else
                // Fallback: Potential overflow
                v_intermediate = (v_operand * W) % Q;
            #endif
                long long v = reduce_mod_q(v_intermediate); // Ensure v is in [0, Q-1]

                // Butterfly computation:
                // X[k] = U + V*W
                // X[k+len] = U - V*W
                poly[i + j] = reduce_mod_q(u + v);         // Upper output
                poly[i + j + len] = reduce_mod_q(u - v);   // Lower output
            }
        }
    }
}

/**
 * @brief Computes the forward negacyclic number theoretic transform.
 */
LongVec NttAlgebra::forward_ntt(const LongVec& poly) {
    LongVec result(N, 0); // Initialize with zeros
    size_t input_len = poly.size();

    // Apply negacyclic twiddle factors (psi^i) coefficient-wise
    for (int i = 0; i < N; ++i) {
        if (i < input_len) {
            long long val_intermediate;
        #if HAS_128_BIT_TYPE
            int128 val_times_psi = internal_wide_multiply(poly[i], psi_powers[i]);
            val_intermediate = static_cast<long long>(val_times_psi % Q);
        #else
            // Fallback: Potential overflow
            val_intermediate = (poly[i] * psi_powers[i]) % Q;
        #endif
            result[i] = reduce_mod_q(val_intermediate);
        }
        // else result[i] remains 0 (implicit padding)
    }

    // Perform standard NTT (DIT requires bit-reversal first)
    bit_reverse_permute(result); // In-place permutation
    ntt_core(result, omega_powers); // In-place NTT core using forward roots

    return result; // Polynomial is now in NTT domain
}

/**
 * @brief Computes the inverse negacyclic Number Theoretic Transform.
 */
LongVec NttAlgebra::inverse_ntt(const LongVec& poly_ntt) {
    LongVec result = poly_ntt; // Copy input (NTT domain)

    // Perform standard inverse NTT (DIT requires bit-reversal first)
    bit_reverse_permute(result); // In-place permutation
    ntt_core(result, inv_omega_powers); // In-place NTT core using inverse roots

    // Apply inverse negacyclic twiddle factors (psi^-i) and scaling (N^-1)
    for (int i = 0; i < N; ++i) {
        // Compute (result[i] * inv_psi_powers[i] * N_inv) mod Q
        long long temp1_intermediate;
        long long final_intermediate;

    #if HAS_128_BIT_TYPE
        // Step 1: result[i] * inv_psi_powers[i]
        int128 temp1_wide = internal_wide_multiply(result[i], inv_psi_powers[i]);
        temp1_intermediate = static_cast<long long>(temp1_wide % Q);
        temp1_intermediate = reduce_mod_q(temp1_intermediate); // Ensure positive

        // Step 2: temp1_intermediate * N_inv
        int128 final_wide = internal_wide_multiply(temp1_intermediate, N_inv);
        final_intermediate = static_cast<long long>(final_wide % Q);
    #else
        // Fallback: Potential overflow
        temp1_intermediate = (result[i] * inv_psi_powers[i]) % Q;
        temp1_intermediate = reduce_mod_q(temp1_intermediate); // Ensure positive

        final_intermediate = (temp1_intermediate * N_inv) % Q;
    #endif

        // Final reduction to ensure [0, Q-1]
        result[i] = reduce_mod_q(final_intermediate);
    }
    return result; // Polynomial is back in coefficient domain
}