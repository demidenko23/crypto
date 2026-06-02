from __future__ import annotations

import sys
import json
import logging
from dataclasses import dataclass
from urllib.error import URLError
from urllib.request import urlopen

REMOTE_URL = "https://aes.cryptohack.org/flipping_cookie"
CRYPTO_BLOCK_SIZE = 16
NETWORK_TIMEOUT = 10

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("cookie_flipping_exploit")


@dataclass(frozen=True, slots=True)
class SessionToken:
    encrypted_payload: bytes
    init_vector: bytes


class CryptoOracleClient:
    """Клієнт для взаємодії з криптографічним оракулом Flipping Cookie"""
    
    @staticmethod
    def _fetch_dict(route: str) -> dict[str, object]:
        api_endpoint = f"{REMOTE_URL}/{route}/"
        try:
            with urlopen(api_endpoint, timeout=NETWORK_TIMEOUT) as response:
                parsed_data = json.load(response)
        except URLError as error:
            logger.error("HTTP communication failed: %s", error)
            raise
        except ValueError as error:
            raise ValueError("Failed to parse API JSON response") from error

        if not isinstance(parsed_data, dict):
            raise ValueError(f"Unexpected JSON format: {type(parsed_data).__name__}")
        return parsed_data

    @classmethod
    def extract_string_field(cls, payload: dict[str, object], key: str) -> str:
        data_string = payload.get(key)
        if not isinstance(data_string, str) or not data_string:
            raise ValueError(f"Required string field {key!r} is missing or empty")
        return data_string

    @classmethod
    def extract_hex_field(cls, payload: dict[str, object], key: str) -> bytes:
        hex_value = cls.extract_string_field(payload, key)
        try:
            return bytes.fromhex(hex_value)
        except ValueError as error:
            raise ValueError(f"Field {key!r} contains invalid hex sequences") from error

    @classmethod
    def obtain_session_cookie(cls) -> SessionToken:
        api_data = cls._fetch_dict("get_cookie")
        
        # Перевірка структури відповіді платформи
        if "iv" in api_data:
            enc_cookie = cls.extract_hex_field(api_data, "cookie")
            iv_vector = cls.extract_hex_field(api_data, "iv")
        else:
            raw_token = cls.extract_hex_field(api_data, "cookie")
            if len(raw_token) < 2 * CRYPTO_BLOCK_SIZE:
                raise ValueError(f"Acquired token length is insufficient: {len(raw_token)}")
            iv_vector = raw_token[:CRYPTO_BLOCK_SIZE]
            enc_cookie = raw_token[CRYPTO_BLOCK_SIZE:]

        if len(iv_vector) != CRYPTO_BLOCK_SIZE:
            raise ValueError(f"Incorrect IV length detected: {len(iv_vector)} bytes")

        if not enc_cookie or len(enc_cookie) % CRYPTO_BLOCK_SIZE != 0:
            raise ValueError(f"Ciphertext is not block-aligned: {len(enc_cookie)} bytes")

        return SessionToken(encrypted_payload=enc_cookie, init_vector=iv_vector)

    @classmethod
    def verify_admin_privileges(cls, ciphertext: bytes, iv: bytes) -> dict[str, object]:
        return cls._fetch_dict(f"check_admin/{ciphertext.hex()}/{iv.hex()}")


def bitwise_xor(first_buffer: bytes, second_buffer: bytes) -> bytes:
    if len(first_buffer) != len(second_buffer):
        raise ValueError("Buffers must be of identical length for XOR transformation")
    return bytes(x ^ y for x, y in zip(first_buffer, second_buffer))


def construct_exploit_iv(original_iv: bytes) -> bytes:
    if len(original_iv) != CRYPTO_BLOCK_SIZE:
        raise ValueError(f"Invalid baseline IV size: {len(original_iv)}")

    # Вирівняні за довжиною маски для модифікації першого блоку тексту
    source_plaintext = b"admin=False"
    target_plaintext = b"admin=True;"
    
    XOR_mask = bitwise_xor(source_plaintext, target_plaintext)
    manipulated_iv = bytearray(original_iv)

    for offset, mask_byte in enumerate(XOR_mask):
        manipulated_iv[offset] ^= mask_byte

    return bytes(manipulated_iv)


def execute_bit_flipping_attack() -> str:
    logger.info("Requesting fresh ciphered cookie structures...")
    session = CryptoOracleClient.obtain_session_cookie()
    
    logger.info("Calculating targeted IV modifications...")
    malicious_iv = construct_exploit_iv(session.init_vector)

    logger.info("Original IV:    %s", session.init_vector.hex())
    logger.info("Malicious IV:   %s", malicious_iv.hex())
    logger.info("Ciphertext:     %s", session.encrypted_payload.hex())

    logger.info("Submitting forged initialization vector to the checker...")
    server_response = CryptoOracleClient.verify_admin_privileges(session.encrypted_payload, malicious_iv)

    if "flag" in server_response:
        return CryptoOracleClient.extract_string_field(server_response, "flag")

    if "error" in server_response:
        error_details = CryptoOracleClient.extract_string_field(server_response, "error")
        raise RuntimeError(f"Privilege escalation rejected by server: {error_details}")

    raise RuntimeError(f"Received uninterpretable server reply: {server_response!r}")


def main() -> None:
    try:
        secret_flag = execute_bit_flipping_attack()
    except (URLError, RuntimeError, ValueError) as exception:
        logger.error("Exploit phase failure: %s", exception)
        sys.exit(1)

    print()
    print("FLAG:", secret_flag)


if __name__ == "__main__":
    main()  