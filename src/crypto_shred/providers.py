import os
from typing import Protocol

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_SIZE = 12


class KeyProvider(Protocol):
    """Wraps and unwraps data keys with a master key that never leaves the provider."""

    def wrap(self, data_key: bytes, subject_id: str) -> bytes: ...

    def unwrap(self, wrapped_key: bytes, subject_id: str) -> bytes: ...


class LocalKeyProvider:
    """Wraps data keys with a local 256-bit master key. Meant for development and tests."""

    def __init__(self, master_key: bytes):
        if len(master_key) != 32:
            raise ValueError("master key must be 32 bytes")
        self._aead = AESGCM(master_key)

    def wrap(self, data_key: bytes, subject_id: str) -> bytes:
        nonce = os.urandom(NONCE_SIZE)
        return nonce + self._aead.encrypt(nonce, data_key, subject_id.encode())

    def unwrap(self, wrapped_key: bytes, subject_id: str) -> bytes:
        nonce, sealed = wrapped_key[:NONCE_SIZE], wrapped_key[NONCE_SIZE:]
        return self._aead.decrypt(nonce, sealed, subject_id.encode())


class KmsKeyProvider:
    """Wraps data keys with an AWS KMS key, binding subject_id as the encryption context."""

    def __init__(self, key_id: str, client=None):
        if client is None:
            import boto3

            client = boto3.client("kms")
        self._key_id = key_id
        self._client = client

    def wrap(self, data_key: bytes, subject_id: str) -> bytes:
        response = self._client.encrypt(
            KeyId=self._key_id,
            Plaintext=data_key,
            EncryptionContext={"subject_id": subject_id},
        )
        return response["CiphertextBlob"]

    def unwrap(self, wrapped_key: bytes, subject_id: str) -> bytes:
        response = self._client.decrypt(
            KeyId=self._key_id,
            CiphertextBlob=wrapped_key,
            EncryptionContext={"subject_id": subject_id},
        )
        return response["Plaintext"]
