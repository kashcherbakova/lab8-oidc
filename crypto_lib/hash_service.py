import hashlib


class HashService:
    """SHA-256 хеш для перевірки цілісності даних."""

    def compute_hash(self, text: str) -> str:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    def verify(self, text: str, expected_hash: str) -> bool:
        return self.compute_hash(text) == expected_hash
