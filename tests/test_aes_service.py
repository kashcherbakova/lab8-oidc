import pytest

from crypto_lib import AesService

aes = AesService()


def test_encrypt_decrypt_roundtrip():
    key = aes.generate_secret_key()
    text = "Повідомлення для AES " * 10
    cipher = aes.encrypt(key, text)
    assert cipher != text
    assert aes.decrypt(key, cipher) == text


def test_generated_key_sizes():
    import base64
    key = aes.generate_secret_key()
    assert len(base64.b64decode(key.key)) == 32
    assert len(base64.b64decode(key.iv)) == 16


def test_decrypt_with_wrong_key_fails():
    cipher = aes.encrypt(aes.generate_secret_key(), "secret")
    with pytest.raises(ValueError):
        aes.decrypt(aes.generate_secret_key(), cipher)
