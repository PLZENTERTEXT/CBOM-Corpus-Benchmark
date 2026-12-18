import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)  # GT-P1


def ed25519_sign(data: bytes) -> bytes:
    key = ed25519.Ed25519PrivateKey.generate()  # GT-P2
    return key.sign(data)


def aes_cbc(data: bytes) -> bytes:
    key = os.urandom(32)
    iv = os.urandom(16)
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()  # GT-P3
    return enc.update(data) + enc.finalize()


def sha1(data: bytes) -> bytes:
    h = hashes.Hash(hashes.SHA1())  # GT-P4
    h.update(data)
    return h.finalize()


def derive(password: bytes) -> bytes:
    salt = os.urandom(16)
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600000)  # GT-P5
    return kdf.derive(password)


if __name__ == "__main__":
    rsa_key()
    ed25519_sign(b"hello")
    aes_cbc(b"0123456789abcdef")
    sha1(b"hello")
    derive(b"secret")
    print("ok")
