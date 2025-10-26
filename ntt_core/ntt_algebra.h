// Copyright (c) 2025 Asier Bastos
// Licensed under the MIT License - see LICENSE file for details.

#ifndef NTT_ALGEBRA_H
#define NTT_ALGEBRA_H

#include <vector>
#include <stdexcept>

// Define LongVec for convenience
typedef std::vector<long long> LongVec;

/**
 * @brief Provides NTT-accelerated polynomial arithmetic using Barrett reduction.
 */
class NttAlgebra {
public:
    /** @brief Constructor. Precomputes NTT and Barrett tables. */
    NttAlgebra(int n, int q, int psi);

    /** @brief Computes (poly1 * poly2) mod (x^N + 1, q). */
    LongVec poly_mul_ntt(const LongVec& poly1, const LongVec& poly2);

    /** @brief Computes (poly1 + poly2) mod q. */
    LongVec poly_add_ntt(const LongVec& poly1, const LongVec& poly2);

    /**
     * @brief Reduces 'value' mod Q [0, Q-1] using constant-time sign handling.
     */
    long long reduce_mod_q(long long value);


private:
    const int N;
    const int Q;

    // --- Barrett Reduction Constant ---
    // Needs to be unsigned for correct calculation with intrinsics/128-bit types
    unsigned long long Q_mu_unsigned; ///< Precomputed constant floor(2^k / Q) for Barrett.

    // --- Modular Arithmetic Helpers ---
    long long power(long long base, long long exp);
    long long mod_inverse(long long a);
    /** @brief Performs Barrett reduction (replaces '% Q' for large values). */
    long long barrett_reduce(long long value);

    // --- Precomputed tables ---
    LongVec psi_powers;
    LongVec inv_psi_powers;
    LongVec omega_powers;
    LongVec inv_omega_powers;
    std::vector<int> rev_table;
    long long N_inv;

    /** @brief Precomputes all necessary tables including Barrett constant. */
    void precompute_tables(int n, int q, int psi_root);

    // --- Core NTT transformations ---
    void bit_reverse_permute(LongVec& poly);
    void ntt_core(LongVec& poly, const LongVec& roots_natural_order);
    LongVec forward_ntt(const LongVec& poly);
    LongVec inverse_ntt(const LongVec& poly_ntt);
    LongVec pointwise_mul(const LongVec& poly1_ntt, const LongVec& poly2_ntt);
};

#endif // NTT_ALGEBRA_H