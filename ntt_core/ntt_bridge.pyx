# Copyright (c) 2025 Asier Bastos
# Licensed under the MIT License - see LICENSE file for details.

# distutils: language = c++
# cython: language_level=3
# cython: boundscheck=False
# cython: wraparound=False
# cython: cdivision=True

"""
Cython bridge exposing the C++ NttAlgebra library to Python.

This module provides a Python class `NttWrapper` that instantiates and interacts
with the underlying C++ NttAlgebra object, enabling high-performance polynomial
arithmetic (multiplication via NTT) directly from Python.
"""

from libcpp.vector cimport vector

# from cython.operator cimport dereference, preincrement # Not strictly needed here

# --- Type definitions ---
# Define a C++ type alias for std::vector<long long> matching the C++ header
ctypedef vector[long long] LongVec

# --- C++ Class declaration ---
# Declare the interface of the C++ NttAlgebra class from the header file
cdef extern from "ntt_algebra.h" namespace "":  # Use empty namespace if not specified in .h
    cdef cppclass NttAlgebra:
        # Constructor: Raises C++ exceptions on invalid parameters
        NttAlgebra(int n, int q, int psi) except +  # 'except +' translates C++ exceptions to Python

        # Exposed methods: Also translate C++ exceptions
        LongVec poly_mul_ntt(const LongVec& poly1, const LongVec& poly2) except +
        LongVec poly_add_ntt(const LongVec& poly1, const LongVec& poly2) except +

# --- Python wrapper class ---
cdef class NttWrapper:
    """
    Python wrapper for the C++ NttAlgebra library.

    Instantiates the C++ NTT engine with specified parameters (N, Q, psi)
    and provides methods for polynomial multiplication and addition, leveraging
    the high-performance C++ implementation.

    Attributes:
        thisptr (NttAlgebra*): Raw pointer to the underlying C++ object.
                               Managed via __cinit__ and __dealloc__.
    """
    cdef NttAlgebra *thisptr  # Pointer to the C++ object

    def __cinit__(self, int n, int q, int psi):
        """
        Constructor called during Python object creation (`NttWrapper(...)`).
        Allocates and initializes the C++ NttAlgebra instance.
        Handles potential C++ exceptions during initialization.
        """
        # Allocate the C++ object on the heap using 'new'
        # The 'except +' in the declaration handles C++ exceptions
        try:
            self.thisptr = new NttAlgebra(n, q, psi)

        except Exception as e:
            # Catch C++ exceptions translated by Cython and re-raise as Python RuntimeError
            error_message = f"Failed to initialize C++ NttAlgebra: {e}"
            raise RuntimeError(error_message) from e

    def __dealloc__(self):
        """
        Destructor called when the Python object's reference count drops to zero.
        Ensures the C++ object's memory is freed using 'del'.
        """
        # Check if the pointer is valid before deleting
        if self.thisptr != NULL:

            del self.thisptr
            self.thisptr = NULL  # Nullify dangling pointer

    def poly_mul(self, poly1: list[int], poly2: list[int]) -> list[int]:
        """
        Performs negacyclic polynomial multiplication using the C++ NTT core.
        Computes (poly1 * poly2) mod (x^N + 1, Q).

        Args:
            poly1 (list[int]): Coefficients of the first polynomial.
            poly2 (list[int]): Coefficients of the second polynomial.

        Returns:
            list[int]: Coefficients of the resulting polynomial.

        Raises:
            RuntimeError: If the underlying C++ call fails.
        """
        # Cython automatically handles list[int] <-> vector<long long> conversions
        try:
            # Call the C++ method via the pointer
            result_vec = self.thisptr.poly_mul_ntt(poly1, poly2)
            # Conversion back to list happens automatically on return
            return result_vec
        except Exception as e:
            raise RuntimeError(f"C++ NttAlgebra::poly_mul_ntt failed: {e}") from e

    def poly_add(self, poly1: list[int], poly2: list[int]) -> list[int]:
        """
        Performs polynomial addition using the C++ core.
        Computes (poly1 + poly2) mod Q, coefficient-wise.

        Note: The C++ implementation reduces each coefficient modulo Q.

        Args:
            poly1 (list[int]): Coefficients of the first polynomial.
            poly2 (list[int]): Coefficients of the second polynomial.

        Returns:
            list[int]: Coefficients of the resulting sum polynomial.

        Raises:
            RuntimeError: If the underlying C++ call fails.
        """
        try:
            # Call the C++ method
            result_vec = self.thisptr.poly_add_ntt(poly1, poly2)
            return result_vec
        except Exception as e:
            raise RuntimeError(f"C++ NttAlgebra::poly_add_ntt failed: {e}") from e
