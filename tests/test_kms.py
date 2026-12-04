import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from crypto_shred import KmsKeyProvider, Shredder, SQLiteKeyStore, SubjectShredded


@pytest.fixture
def kms_provider(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    with mock_aws():
        client = boto3.client("kms", region_name="eu-central-1")
        key_id = client.create_key()["KeyMetadata"]["KeyId"]
        yield KmsKeyProvider(key_id, client=client)


def test_round_trip_and_shred_with_kms(kms_provider):
    shredder = Shredder(kms_provider, SQLiteKeyStore())
    blob = shredder.encrypt("alice", b"alice data")
    assert shredder.decrypt("alice", blob) == b"alice data"

    shredder.shred("alice")
    with pytest.raises(SubjectShredded):
        shredder.decrypt("alice", blob)


def test_kms_rejects_key_unwrapped_for_another_subject(kms_provider):
    wrapped = kms_provider.wrap(b"k" * 32, "alice")

    with pytest.raises(ClientError):
        kms_provider.unwrap(wrapped, "bob")
