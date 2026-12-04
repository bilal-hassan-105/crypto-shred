import os

import pytest
from cryptography.exceptions import InvalidTag

from crypto_shred import LocalKeyProvider, Shredder, SQLiteKeyStore, SubjectShredded


@pytest.fixture
def master_key():
    return os.urandom(32)


@pytest.fixture
def shredder(master_key):
    return Shredder(LocalKeyProvider(master_key), SQLiteKeyStore())


def test_round_trip(shredder):
    blob = shredder.encrypt("alice", b"alice@example.com")
    assert shredder.decrypt("alice", blob) == b"alice@example.com"


def test_same_plaintext_encrypts_differently(shredder):
    assert shredder.encrypt("alice", b"x") != shredder.encrypt("alice", b"x")


def test_shred_erases_only_that_subject(shredder):
    alice = shredder.encrypt("alice", b"alice data")
    bob = shredder.encrypt("bob", b"bob data")

    assert shredder.shred("alice") is True

    with pytest.raises(SubjectShredded):
        shredder.decrypt("alice", alice)
    assert shredder.decrypt("bob", bob) == b"bob data"


def test_shred_unknown_subject_returns_false(shredder):
    assert shredder.shred("nobody") is False


def test_ciphertext_is_bound_to_its_subject(shredder):
    alice = shredder.encrypt("alice", b"alice data")
    shredder.encrypt("bob", b"gives bob a key")

    with pytest.raises(InvalidTag):
        shredder.decrypt("bob", alice)


def test_tampered_ciphertext_is_rejected(shredder):
    blob = bytearray(shredder.encrypt("alice", b"alice data"))
    blob[-1] ^= 1

    with pytest.raises(InvalidTag):
        shredder.decrypt("alice", bytes(blob))


def test_unknown_format_is_rejected(shredder):
    with pytest.raises(ValueError):
        shredder.decrypt("alice", b"\x09garbage")


def test_wrong_master_key_cannot_unwrap(master_key):
    store = SQLiteKeyStore()
    blob = Shredder(LocalKeyProvider(master_key), store).encrypt("alice", b"secret")

    with pytest.raises(InvalidTag):
        Shredder(LocalKeyProvider(os.urandom(32)), store).decrypt("alice", blob)


def test_keys_and_shreds_persist_across_restarts(master_key, tmp_path):
    path = str(tmp_path / "keys.db")
    alice = Shredder(LocalKeyProvider(master_key), SQLiteKeyStore(path)).encrypt("alice", b"a")
    bob = Shredder(LocalKeyProvider(master_key), SQLiteKeyStore(path)).encrypt("bob", b"b")

    Shredder(LocalKeyProvider(master_key), SQLiteKeyStore(path)).shred("alice")

    restarted = Shredder(LocalKeyProvider(master_key), SQLiteKeyStore(path))
    assert restarted.decrypt("bob", bob) == b"b"
    with pytest.raises(SubjectShredded):
        restarted.decrypt("alice", alice)


def test_first_stored_key_wins():
    store = SQLiteKeyStore()
    assert store.put_if_absent("alice", b"first") == b"first"
    assert store.put_if_absent("alice", b"second") == b"first"


def test_master_key_must_be_256_bits():
    with pytest.raises(ValueError):
        LocalKeyProvider(b"too short")
