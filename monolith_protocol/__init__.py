# Copyright (c) 2025 Asier Bastos
# Licensed under the MIT License - see LICENSE file for details.

"""
Initializes the monolith_protocol package, ensuring core dependencies are available
and conditionally exposing optional PKE backends (BSA and BSP).
"""
import sys

# --- Core Components ---
try:
    from .pke_interface import PKEInterface
    from .symmetric import SymmetricCipher
    from .monolith import MonolithProtocol
except ImportError as e:
    # A failure here indicates critical missing files or dependency issues in the core structure.
    print(f"Fatal Error: Could not import core protocol components: {e}", file=sys.stderr)
    raise

# --- Optional PKE Backends ---

# Attempt to load the BSA backend (Custom Ring-LWE implementation).
try:
    from .bsa_pke import BSA_PKE

    _BSA_AVAILABLE = True
except Exception:
    BSA_PKE = None
    _BSA_AVAILABLE = False
    print("Info: BSA_PKE backend unavailable. Verify ntt_core compilation and dependencies.", file=sys.stderr)

# Attempt to load the BSP backend (Standard Kyber implementation).
try:
    from .bsp_pke import BSP_PKE

    _BSP_AVAILABLE = True
except Exception:
    BSP_PKE = None
    _BSP_AVAILABLE = False
    print("Info: BSP_PKE backend unavailable. Verify 'kyber-py' library installation.", file=sys.stderr)

# Define all available components for package exports.
__all__ = [
    'PKEInterface',
    'SymmetricCipher',
    'MonolithProtocol',
]
# Conditionally append specific PKE backends based on successful imports.
if _BSA_AVAILABLE: __all__.append('BSA_PKE')
if _BSP_AVAILABLE: __all__.append('BSP_PKE')
