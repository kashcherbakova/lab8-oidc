import pytest

from crypto_lib import RsaService

rsa = RsaService()
keys = rsa.generate_crypto_keys()


def test_encrypt_decrypt_roundtrip():
    text = "Привіт, RSA! Hello 123"
    cipher = rsa.encrypt(keys.public_key, text)
    assert cipher != text
    assert rsa.decrypt(keys.private_key, cipher) == text


def test_encrypt_is_randomized():
    # OAEP дає різний шифротекст для однакових даних
    assert rsa.encrypt(keys.public_key, "abc") != rsa.encrypt(keys.public_key, "abc")


def test_decrypt_with_wrong_key_fails():
    other = rsa.generate_crypto_keys()
    cipher = rsa.encrypt(keys.public_key, "secret")
    with pytest.raises(ValueError):
        rsa.decrypt(other.private_key, cipher)
