from crypto_lib import HashService

h = HashService()


def test_hash_is_sha256_hex():
    assert h.compute_hash("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_verify_detects_change():
    digest = h.compute_hash("Привіт")
    assert h.verify("Привіт", digest)
    assert not h.verify("Привіт!", digest)
