# Copyright (c) 2025 Asier Bastos
# Licensed under the MIT License - see LICENSE file for details.

import os
import sys

from Cython.Build import cythonize
from setuptools import setup, Extension

# --- Configuration ---
CORE_DIR = 'ntt_core'  # Directory containing the C++/Cython source


# Define optimized flags based on the operating system and compiler.
compile_args = []
link_args = []

if sys.platform == 'win32':
    # MSVC specific flags
    compile_args = ["/std:c++17", "/O2", "/W3"]
    link_args = []
elif sys.platform == 'darwin':
    # macOS/Clang specific flags
    compile_args = ["-std=c++17", "-O3", "-stdlib=libc++", "-mmacosx-version-min=10.9"]
    link_args = ["-stdlib=libc++", "-mmacosx-version-min=10.9"]
else:  # Assume linux with GCC or Clang
    compile_args = ["-std=c++17", "-O3", "-Wall", "-Wextra", "-march=native"]
    link_args = []

# --- Cython extension definition ---
extensions = []
# Conditionally define the C++ extension only if the source directory exists
if os.path.isdir(CORE_DIR):
    print(f"Directory '{CORE_DIR}' found. Configuring C++/Cython extension for BSA...")
    extensions.append(
        Extension(
            # Output module path: ntt_core.ntt_bridge
            name="ntt_core.ntt_bridge",
            sources=[
                os.path.join(CORE_DIR, "ntt_bridge.pyx"),
                os.path.join(CORE_DIR, "ntt_algebra.cpp")
            ],
            include_dirs=[CORE_DIR],  # For ntt_algebra.h
            language="c++",
            extra_compile_args=compile_args,
            extra_link_args=link_args,
        )
    )
else:
    print(f"Directory '{CORE_DIR}' not found. C++/Cython compilation skipped (BSA option unavailable).")

# --- setuptools configuration ---
setup(
    # --- Package metadata ---
    name="bsa_bsp_monolith",
    version="0.1.0",
    description="BSA/BSP-Monolith: Post-Quantum hybrid Encryption Protocol Suite",
    long_description=open('README.md', encoding='utf-8').read(),
    long_description_content_type="text/markdown",
    author="Asier Bastos",
    url="https://github.com/AlphaReisa/BSA-BSP-Monolith",
    license="MIT",

    # --- Build configuration ---
    # Define Python packages included in the distribution
    packages=['monolith_protocol', 'ntt_core'],
    # Specify the root directory for packages
    package_dir={'': '.'},
    # Compile Cython extensions if defined
    ext_modules=cythonize(
        extensions,
        compiler_directives={'language_level': "3"}  # Enforce Python 3 semantics
    ) if extensions else [],

    # --- Dependencies and compatibility ---
    # Read dependencies from requirements.txt
    install_requires=open('requirements.txt').read().splitlines(),
    # Minimum Python version required
    python_requires='>=3.10',

    # --- PyPI classifiers (Metadata for package index) ---
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "Intended Audience :: Science/Research",
        "Operating System :: OS independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Programming Language :: Python :: 3.13",
        "Programming Language :: Python :: 3.14",
        "Programming Language :: C++",
        "Topic :: Security :: Cryptography",
        "Topic :: Software development :: Libraries :: Python modules",
    ],
    # Cython extensions often require shared libraries not to be zipped
    zip_safe=False,
)
