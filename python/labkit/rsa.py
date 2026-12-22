"""The RSA steps the identity provider and the service providers need, with the standard library only.

You do not need to read this file to do the exercises. It makes RSA-2048 keys, and signs and
checks RSASSA-PKCS1-v1_5 signatures with SHA-256 (RFC 8017 section 8.2), the algorithm that
the lab's XML signatures name as rsa-sha256. It is for this classroom game only: real programs
should use a maintained, reviewed library.
"""

import hashlib
import secrets
from collections import namedtuple

PublicKey = namedtuple("PublicKey", "n e")
PrivateKey = namedtuple("PrivateKey", "n e d")

EXPONENT = 65537
# The fixed DER bytes that say "a SHA-256 hash follows" (RFC 8017 section 9.2, note 1).
SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")
SMALL_PRIMES = [p for p in range(3, 2000, 2) if all(p % q for q in range(3, int(p**0.5) + 1, 2))]


def _is_prime(number, rounds=8):
    """Miller-Rabin test with random bases, after trial division by small primes."""
    if any(number % prime == 0 for prime in SMALL_PRIMES):
        return False
    odd, twos = number - 1, 0
    while odd % 2 == 0:
        odd, twos = odd // 2, twos + 1
    for _ in range(rounds):
        value = pow(secrets.randbelow(number - 3) + 2, odd, number)
        if value in (1, number - 1):
            continue
        for _ in range(twos - 1):
            value = value * value % number
            if value == number - 1:
                break
        else:
            return False
    return True


def _random_prime(bits):
    while True:
        # The two top bits are set, so the product of two such primes has full length.
        number = secrets.randbits(bits) | (3 << (bits - 2)) | 1
        if number % EXPONENT != 1 and _is_prime(number):
            return number


def generate_key(bits=2048):
    p = _random_prime(bits // 2)
    q = _random_prime(bits // 2)
    while q == p:
        q = _random_prime(bits // 2)
    return PrivateKey(p * q, EXPONENT, pow(EXPONENT, -1, (p - 1) * (q - 1)))


def public_key(key):
    return PublicKey(key.n, key.e)


def _encoded_hash(message, size):
    """The padded block that a signature must open to."""
    tail = SHA256_PREFIX + hashlib.sha256(message).digest()
    return b"\x00\x01" + b"\xff" * (size - len(tail) - 3) + b"\x00" + tail


def sign(key, message):
    size = (key.n.bit_length() + 7) // 8
    block = int.from_bytes(_encoded_hash(message, size), "big")
    return pow(block, key.d, key.n).to_bytes(size, "big")


def verify(key, message, signature):
    size = (key.n.bit_length() + 7) // 8
    number = int.from_bytes(signature, "big")
    if len(signature) != size or number >= key.n:
        return False
    return pow(number, key.e, key.n).to_bytes(size, "big") == _encoded_hash(message, size)
