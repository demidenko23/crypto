from __future__ import annotations

import os
import sys
from collections.abc import Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

CONSOLE_BORDER = "-" * 75
ASSOCIATED_DATA = b"lab5-context-validation"


def inject_bit_error(payload: bytes) -> bytes:
    if not payload:
        raise ValueError("Payload to tamper with cannot be empty")

    corrupted = bytearray(payload)
    corrupted[0] ^= 0x01
    return bytes(corrupted)


def render_header(section_name: str) -> None:
    print(CONSOLE_BORDER)
    print(f"🔬 {section_name.upper()}")
    print(CONSOLE_BORDER)


def evaluate_integrity_check(
    decryption_routine: Callable[[bytes], bytes],
    manipulated_data: bytes,
) -> bool:
    try:
        decryption_routine(manipulated_data)
    except InvalidTag:
        print("Integrity verification status: REJECTED (InvalidTag)")
        return True

    print("Integrity verification status: ACCEPTED (Vulnerable)")
    return False


def run_chacha20_poly1305_evaluation() -> bool:
    render_header("ChaCha20-Poly1305 AEAD Engine")

    secret_key = ChaCha20Poly1305.generate_key()
    aead_instance = ChaCha20Poly1305(secret_key)
    session_nonce = os.urandom(12)
    
    source_plaintext = b"Secret message"
    encrypted_stream = aead_instance.encrypt(session_nonce, source_plaintext, ASSOCIATED_DATA)
    verified_plaintext = aead_instance.decrypt(session_nonce, encrypted_stream, ASSOCIATED_DATA)
    altered_stream = inject_bit_error(encrypted_stream)

    print("Source Plaintext:       ", source_plaintext)
    print("Associated Context (AAD):", ASSOCIATED_DATA)
    print("Generated Nonce (hex):  ", session_nonce.hex())
    print("Ciphertext with Tag:    ", encrypted_stream.hex())
    print("Verified Plaintext:     ", verified_plaintext)
    print("Altered Stream (hex):   ", altered_stream.hex())

    return evaluate_integrity_check(
        lambda cipher_in: aead_instance.decrypt(session_nonce, cipher_in, ASSOCIATED_DATA),
        altered_stream,
    )


def run_aes_gcm_evaluation() -> bool:
    print()
    render_header("AES-GCM (128-bit) AEAD Engine")

    secret_key = AESGCM.generate_key(bit_length=128)
    aead_instance = AESGCM(secret_key)
    session_nonce = os.urandom(12)
    
    source_plaintext = b"Attack at dawn"
    encrypted_stream = aead_instance.encrypt(session_nonce, source_plaintext, ASSOCIATED_DATA)
    verified_plaintext = aead_instance.decrypt(session_nonce, encrypted_stream, ASSOCIATED_DATA)
    altered_stream = inject_bit_error(encrypted_stream)

    print("Source Plaintext:       ", source_plaintext)
    print("Associated Context (AAD):", ASSOCIATED_DATA)
    print("Generated Nonce (hex):  ", session_nonce.hex())
    print("Ciphertext with Tag:    ", encrypted_stream.hex())
    print("Verified Plaintext:     ", verified_plaintext)
    print("Altered Stream (hex):   ", altered_stream.hex())

    return evaluate_integrity_check(
        lambda cipher_in: aead_instance.decrypt(session_nonce, cipher_in, ASSOCIATED_DATA),
        altered_stream,
    )


def main() -> None:
    evaluation_matrix = [
        run_chacha20_poly1305_evaluation(),
        run_aes_gcm_evaluation()
    ]

    print()
    render_header("Experimental Conclusion")

    if all(evaluation_matrix):
        print("[➔] Analysis complete: Both cryptographic systems successfully detected bit modification.")
        print("[➔] Summary: ChaCha20-Poly1305 and AES-GCM fully preserve confidentiality, integrity, and authenticity.")
        return

    print("[-] Operational anomaly: Fabricated or altered ciphertext slipped past the integrity boundary.")
    sys.exit(1)


if __name__ == "__main__":
    main()