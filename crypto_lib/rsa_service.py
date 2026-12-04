import base64
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


@dataclass
class RsaKeys:
    public_key: str   # base64(DER SubjectPublicKeyInfo)
    private_key: str  # base64(DER PKCS#8)


_OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


class RsaService:
    """Генерація пари RSA-ключів, шифрування публічним та розшифрування приватним ключем."""

    def __init__(self, key_size: int = 2048):
        self.key_size = key_size

    def generate_crypto_keys(self) -> RsaKeys:
        private = rsa.generate_private_key(public_exponent=65537, key_size=self.key_size)
        priv_der = private.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        pub_der = private.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return RsaKeys(base64.b64encode(pub_der).decode(), base64.b64encode(priv_der).decode())

    def encrypt(self, public_key: str, plain_text: str) -> str:
        key = serialization.load_der_public_key(base64.b64decode(public_key))
        return base64.b64encode(key.encrypt(plain_text.encode("utf-8"), _OAEP)).decode()

    def decrypt(self, private_key: str, cipher_text: str) -> str:
        key = serialization.load_der_private_key(base64.b64decode(private_key), password=None)
        return key.decrypt(base64.b64decode(cipher_text), _OAEP).decode("utf-8")
