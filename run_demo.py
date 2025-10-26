# Copyright (c) 2025 Asier Bastos
# Licensed under the MIT License - see LICENSE file for details.

import argparse
import os
import sys
import time

import numpy as np

# Import necessary components from the monolith_protocol package
try:
    # Use __init__.py to import everything needed from the package
    from monolith_protocol import BSA_PKE, BSP_PKE, MonolithProtocol, PKEInterface

    # Check which KEMs are actually available based on successful imports/compilations
    _BSA_AVAILABLE = 'BSA_PKE' in locals() and BSA_PKE is not None  # Check actual class existence
    _BSP_AVAILABLE = 'BSP_PKE' in locals() and BSP_PKE is not None  # Check actual class existence
except ImportError as e:
    print(f"Error importing from monolith_protocol package: {e}", file=sys.stderr)
    print("Ensure __init__.py exists and dependencies (numpy, cryptography, kyber-py, Cython for BSA) are installed.",
          file=sys.stderr)
    print("If using BSA, ensure ntt_core was compiled successfully via setup.py.", file=sys.stderr)
    sys.exit(1)

# --- Global configuration ---
# Use secure randomness from the OS by setting SEED to None.
# Set to a specific integer for deterministic testing only.
SEED = None



def run_demo(kem_choice: str):
    """Executes the Monolith protocol demonstration with the selected KEM implementation."""

    print(f"\n--- BSA/BSP-Monolith DEMO using {kem_choice.upper()} KEM ---")

    # --- Initialization ---
    pke_class = None
    pke_args = {}

    # Select the PKE class based on the command-line argument
    if kem_choice == 'bsa':
        if not _BSA_AVAILABLE:
            print("Fatal Error: BSA_PKE module requested but is not available.", file=sys.stderr)
            print(
                "Ensure the ntt_core C++ extension was compiled successfully using 'python setup.py build_ext --inplace'.",
                file=sys.stderr)
            sys.exit(1)
        pke_class = BSA_PKE
        # BSA_PKE requires the NumPy random generator instance for reproducibility if SEED is set
        pke_args = {'seed_obj': np.random.default_rng(SEED)}
        print("Selected KEM Implementation: BSA (Custom Ring-LWE with C++ NTT)")
    elif kem_choice == 'bsp':
        if not _BSP_AVAILABLE:
            print("Fatal Error: BSP_PKE module requested but is not available.", file=sys.stderr)
            print("Ensure the 'kyber-py' library is installed ('pip install kyber-py').", file=sys.stderr)
            sys.exit(1)
        pke_class = BSP_PKE
        # BSP_PKE (using kyber-py) handles its own randomness internally via os.urandom
        pke_args = {}
        print("Selected KEM Implementation: BSP (Standard Kyber/ML-KEM via kyber-py)")
    else:
        # This branch should be unreachable due to argparse choices validation
        print(f"Fatal Error: Invalid KEM choice '{kem_choice}' provided.", file=sys.stderr)
        sys.exit(1)

    # Instantiate the main protocol controller
    try:
        protocol = MonolithProtocol(pke_class=pke_class, pke_args=pke_args)
    except Exception as e:
        print(f"Fatal Error initializing MonolithProtocol: {e}", file=sys.stderr)
        sys.exit(1)

    # Simple dictionary to simulate untrusted cloud storage
    Cloud_Storage = {}

    # --- Step 0: Add and pair Devices ---
    print("\n[0] Setting up and pairing devices ('Laptop_Alice', 'Phone_Alice')...")
    try:
        protocol.add_device("Laptop_Alice")
        protocol.add_device("Phone_Alice")
        if not protocol.pair_devices("Laptop_Alice", "Phone_Alice"):
            # Stop if pairing fails; error message already printed by pair_devices
            sys.exit(1)
    except Exception as e:
        print(f"Fatal Error during device setup or pairing: {e}", file=sys.stderr)
        sys.exit(1)

    # --- Step 1: Encrypt and upload from laptop ---
    print("\n[1] Laptop encrypting 'confidential_report.pdf' for phone...")
    try:
        # Simulate ~1MB of random data for the file content
        original_data = os.urandom(1 * 1024 * 1024)
    except MemoryError:
        print("    (Memory low, using smaller 100KB data for demo)")
        original_data = os.urandom(100 * 1024)  # Fallback to 100KB
    print(f"    Original data size: {len(original_data) / 1024:.1f} KB")

    start_encrypt_total = time.perf_counter()
    # Execute the full hybrid encryption process defined in the protocol class
    upload_package = protocol.encrypt_and_prepare_upload(
        from_device_id="Laptop_Alice",
        to_device_id="Phone_Alice",
        data=original_data,
        file_name="confidential_report.pdf"  # Base name for cloud artifacts
    )
    end_encrypt_total = time.perf_counter()

    if upload_package:
        duration_ms = (end_encrypt_total - start_encrypt_total) * 1000
        print(f"    -> Full hybrid encryption process completed in: {duration_ms:.2f} ms")
        # Simulate uploading artifacts to the cloud storage dictionary
        Cloud_Storage[upload_package['cloud_file_name']] = upload_package['data_ciphertext']
        Cloud_Storage[upload_package['cloud_keywrap_name']] = upload_package['key_ciphertext']
        print(
            f"    -> Uploaded cata CT: '{upload_package['cloud_file_name']}' ({len(upload_package['data_ciphertext']) / 1024:.1f} KB)")
        print(
            f"    -> Uploaded key CT: '{upload_package['cloud_keywrap_name']}' ({len(upload_package['key_ciphertext'])} bytes)")
    else:
        # Error details should have been printed by encrypt_and_prepare_upload
        print("    -> CRITICAL ERROR during encryption/upload preparation.", file=sys.stderr)
        sys.exit(1)

    # --- Step 2: Download & Decrypt on Phone ---
    print("\n[2] Phone downloading and decrypting 'confidential_report.pdf'...")
    try:
        # Construct expected filenames based on protocol convention
        file_id = "confidential_report.pdf"
        from_dev = "Laptop_Alice"
        to_dev = "Phone_Alice"
        kem_tag_ext = "bsa.keywrap" if kem_choice == 'bsa' else "bsp.keywrap"
        cloud_file_name = f"{file_id}.{from_dev}_to_{to_dev}.enc"
        cloud_keywrap_name = f"{file_id}.{from_dev}_to_{to_dev}.{kem_tag_ext}"

        # Simulate downloading from the cloud storage dictionary
        downloaded_data_ct = Cloud_Storage[cloud_file_name]
        downloaded_key_ct = Cloud_Storage[cloud_keywrap_name]
        print("    -> Downloaded encrypted data and key ciphertext from cloud simulation.")
    except KeyError as e:
        print(f"Error: Could not find expected file in cloud storage simulation: {e}. Check filenames.",
              file=sys.stderr)
        sys.exit(1)

    start_decrypt_total = time.perf_counter()
    # Execute the full hybrid decryption process
    decrypted_data = protocol.download_and_decrypt(
        device_id="Phone_Alice",
        data_ciphertext=downloaded_data_ct,
        key_ciphertext=downloaded_key_ct  # KEM ciphertext
    )
    end_decrypt_total = time.perf_counter()

    if decrypted_data is not None:
        duration_ms = (end_decrypt_total - start_decrypt_total) * 1000
        print(f"    -> Full hybrid decryption process completed in: {duration_ms:.2f} ms")
    else:
        # Specific error details should have been printed by download_and_decrypt
        print("    -> ERROR during decryption process.", file=sys.stderr)

    # --- Step 3: Verification ---
    print("\n[3] Verifying decryption result...")
    if decrypted_data is not None and decrypted_data == original_data:
        print("    SUCCESS: Decrypted data perfectly matches original data.")
        # Print a small sample for visual confirmation (optional)
        # print(f"    Content sample (first 60 bytes): {decrypted_data[:60]}...")
    elif decrypted_data is None:
        print(
            "    FAILURE: Decryption process failed (returned None). Check previous error messages (e.g., KEM failure, AES InvalidTag).")
    else:
        # This case suggests AES decryption succeeded structurally but yielded incorrect plaintext.
        # This points towards a potential logic error in KDF or key handling, rather than tampering.
        print("    CRITICAL FAILURE: Decrypted data does NOT match original data, despite apparent decryption success!")
        print(f"    Original data length: {len(original_data)}, Decrypted data length: {len(decrypted_data)}")
        # Find first mismatch (optional detail for debugging)
        mismatch_found = False
        limit = min(len(original_data), len(decrypted_data), 100)  # Check first 100 bytes
        for i in range(limit):
            if original_data[i] != decrypted_data[i]:
                print(f"    First mismatch detected at byte index {i}.")
                mismatch_found = True
                break
        if not mismatch_found and len(original_data) != len(decrypted_data):
            print(f"    Data lengths differ.")


# --- Script Entry Point ---
if __name__ == "__main__":
    # Configure command-line argument parser
    parser = argparse.ArgumentParser(description='BSA/BSP-Monolith demo: Post-Quantum + AES hybrid encryption.')

    # Determine available KEM choices based on successful imports/compilation
    available_kems = []
    if _BSA_AVAILABLE: available_kems.append('bsa')
    if _BSP_AVAILABLE: available_kems.append('bsp')

    # Exit if no KEM implementations are functional
    if not available_kems:
        print("Fatal Error: No KEM implementations (BSA or BSP) are available.", file=sys.stderr)
        print(" - For BSA, ensure ntt_core was compiled successfully.", file=sys.stderr)
        print(" - For BSP, ensure 'kyber-py' is installed.", file=sys.stderr)
        sys.exit(1)

    # Define the required --kem argument
    parser.add_argument('--kem', type=str, choices=available_kems, required=True,
                        help=f"Select the KEM implementation: {' / '.join(available_kems)} "
                             f"('bsa' = Custom Ring-LWE, 'bsp' = Standard Kyber)")

    # Parse command-line arguments
    args = parser.parse_args()

    # Execute the main demo function with the selected KEM
    try:
        run_demo(args.kem)
    except Exception as main_e:
        # Catch any unexpected top-level exceptions during the demo run
        print(f"\n--- UNHANDLED EXCEPTION CAUGHT ---", file=sys.stderr)
        print(f"An unexpected error occurred during the demo: {main_e}", file=sys.stderr)
        # Optionally add full traceback for debugging:
        # import traceback
        # traceback.print_exc()
        sys.exit(1)  # Exit with error code

    print("\nDemo finished successfully.")
