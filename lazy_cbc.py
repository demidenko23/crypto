from __future__ import annotations

import sys
import json
import logging
from dataclasses import dataclass
from urllib.error import URLError
from urllib.request import urlopen

TARGET_URL = "https://aes.cryptohack.org/lazy_cbc"
AES_BLOCK_LEN = 16
REQ_TIMEOUT = 10

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("lazy_cbc_attack")


@dataclass(frozen=True, slots=True)
class AttackOutcome:
    initial_block: bytes
    extracted_key: bytes
    secret_flag: str


def compute_xor(first: bytes, second: bytes) -> bytes:
    if len(first) != len(second):
        raise ValueError(f"Size mismatch for XOR operation: {len(first)} vs {len(second)}")
    return bytes(x ^ y for x, y in zip(first, second))


def query_api(endpoint: str) -> dict[str, object]:
    api_endpoint = f"{TARGET_URL}/{endpoint}/"
    try:
        with urlopen(api_endpoint, timeout=REQ_TIMEOUT) as resp:
            payload = json.load(resp)
    except URLError as error:
        logger.error("Network communication error: %s", error)
        raise
    except ValueError as error:
        raise ValueError("Received malformed JSON from API") from error

    if not isinstance(payload, dict):
        raise ValueError(f"Invalid API response structure: {type(payload).__name__}")
    return payload


def extract_string(payload: dict[str, object], key_name: str) -> str:
    data_value = payload.get(key_name)
    if not isinstance(data_value, str) or not data_value:
        raise ValueError(f"Field {key_name!r} is missing or empty in payload: {payload!r}")
    return data_value


def extract_hex_bytes(payload: dict[str, object], key_name: str) -> bytes:
    hex_str = extract_string(payload, key_name)
    try:
        return bytes.fromhex(hex_str)
    except ValueError as error:
        raise ValueError(f"Field {key_name!r} contains non-hex sequence: {hex_str!r}") from error


def isolate_plaintext_hex(error_str: str) -> bytes:
    components = error_str.split(": ")
    if len(components) < 2:
        raise ValueError(f"Unable to parse decrypted hex from server error: {error_str!r}")
    
    hex_data = components[1]
    try:
        return bytes.fromhex(hex_data)
    except ValueError as error:
        raise ValueError(f"Failed decoding hex sequence from error text: {error_str!r}") from error


def execute_encryption(raw_data: bytes) -> bytes:
    server_reply = query_api(f"encrypt/{raw_data.hex()}")
    cipher_bytes = extract_hex_bytes(server_reply, "ciphertext")
    if len(cipher_bytes) < AES_BLOCK_LEN or len(cipher_bytes) % AES_BLOCK_LEN != 0:
        raise ValueError(f"Unexpected cipher length received: {len(cipher_bytes)}")
    return cipher_bytes


def execute_decryption(cipher_data: bytes) -> dict[str, object]:
    return query_api(f"receive/{cipher_data.hex()}")


def fetch_flag(recovered_key: bytes) -> str:
    server_reply = query_api(f"get_flag/{recovered_key.hex()}")
    flag_bytes = extract_hex_bytes(server_reply, "plaintext")
    return flag_bytes.decode("utf-8")


def run_cbc_oracle_attack() -> AttackOutcome:
    sample_block = b"B" * AES_BLOCK_LEN
    full_ciphertext = execute_encryption(sample_block)
    
    block_c1 = full_ciphertext[:AES_BLOCK_LEN]
    zero_block = bytes(AES_BLOCK_LEN)
    crafted_payload = block_c1 + zero_block + block_c1

    logger.info("Extracted C1 block: %s", block_c1.hex())
    logger.info("Constructed exploit payload: %s", crafted_payload.hex())

    api_result = execute_decryption(crafted_payload)
    error_details = extract_string(api_result, "error")
    decrypted_stream = isolate_plaintext_hex(error_details)

    expected_min_len = 3 * AES_BLOCK_LEN
    if len(decrypted_stream) < expected_min_len:
        raise ValueError(f"Insufficent stream length received: {len(decrypted_stream)} bytes")

    block_p1 = decrypted_stream[:AES_BLOCK_LEN]
    block_p3 = decrypted_stream[2 * AES_BLOCK_LEN : 3 * AES_BLOCK_LEN]
    
    secret_key = compute_xor(block_p1, block_p3)
    logger.info("Secret cryptographic key isolated: %s", secret_key.hex())
    
    flag_string = fetch_flag(secret_key)
    return AttackOutcome(initial_block=block_c1, extracted_key=secret_key, secret_flag=flag_string)


def main() -> None:
    try:
        attack_summary = run_cbc_oracle_attack()
    except (RuntimeError, ValueError, URLError) as error:
        logger.error("Exploit execution halted: %s", error)
        sys.exit(1)

    print()
    print("Recovered KEY:", attack_summary.extracted_key.hex())
    print("FLAG:", attack_summary.secret_flag)


if __name__ == "__main__":
    main()