import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto_shred.providers import KeyProvider
from crypto_shred.stores import KeyStore

FORMAT_VERSION = b"\x01"
NONCE_SIZE = 12


class SubjectShredded(Exception):
    """The subject has no data key, so its ciphertext can never be decrypted again."""


class Shredder:
    """Encrypts each subject's data under its own key; destroying that key erases the data."""

    def __init__(self, provider: KeyProvider, store: KeyStore):
        self._provider = provider
        self._store = store

    def encrypt(self, subject_id: str, plaintext: bytes) -> bytes:
        nonce = os.urandom(NONCE_SIZE)
        sealed = AESGCM(self._data_key(subject_id, create=True)).encrypt(
            nonce, plaintext, subject_id.encode()
        )
        return FORMAT_VERSION + nonce + sealed

    def decrypt(self, subject_id: str, blob: bytes) -> bytes:
        if blob[:1] != FORMAT_VERSION:
            raise ValueError("unsupported ciphertext format")
        nonce, sealed = blob[1 : 1 + NONCE_SIZE], blob[1 + NONCE_SIZE :]
        return AESGCM(self._data_key(subject_id, create=False)).decrypt(
            nonce, sealed, subject_id.encode()
        )

    def shred(self, subject_id: str) -> bool:
        """Destroys the subject's key. Returns False if there was no key to destroy."""
        return self._store.delete(subject_id)

    # ponytail: unwraps on every call; add a short-TTL key cache if KMS latency or cost
    # matters, keeping in mind a cached key outlives shred() until it expires.
    def _data_key(self, subject_id: str, create: bool) -> bytes:
        wrapped = self._store.get(subject_id)
        if wrapped is None:
            if not create:
                raise SubjectShredded(subject_id)
            new_key = self._provider.wrap(AESGCM.generate_key(bit_length=256), subject_id)
            wrapped = self._store.put_if_absent(subject_id, new_key)
        return self._provider.unwrap(wrapped, subject_id)
