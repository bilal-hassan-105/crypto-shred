# crypto-shred

**Per-subject envelope encryption for GDPR crypto-erasure.**

Every data subject (a user, a guest, a customer) gets their **own data key**. Delete that key and all of their data becomes unreadable everywhere at once: in the live database, in replicas, in logs and in **backups you cannot edit**.

## Why

1. GDPR Article 17 gives people the **right to erasure**.
2. Deleting rows is easy. Deleting them from **every backup, snapshot and export** is not.
3. Crypto-erasure fixes this: keep data encrypted per subject, and **erase by destroying the key**.

## How it works

```
                 ┌──────────────────────┐
                 │  Master key (KMS)    │   never leaves KMS
                 └──────────┬───────────┘
                            │ wraps / unwraps
                            ▼
  KeyStore     ┌─────────────────────────────┐
  (small,      │ alice → wrapped data key A  │◄── shred("alice") deletes this row
   no long     │ bob   → wrapped data key B  │
   backups)    └──────────────┬──────────────┘
                              │ data key A
                              ▼
  Your DB      ┌─────────────────────────────┐
  (+ backups)  │ alice.email = AES-GCM(A, …) │   unreadable forever once A is gone
               │ bob.email   = AES-GCM(B, …) │
               └─────────────────────────────┘
```

## Usage

```bash
pip install "crypto-shred[aws] @ git+https://github.com/bilal-hassan-105/crypto-shred"
```

```python
from crypto_shred import KmsKeyProvider, Shredder, SQLiteKeyStore, SubjectShredded

shredder = Shredder(KmsKeyProvider("alias/crypto-shred"), SQLiteKeyStore("keys.db"))

blob = shredder.encrypt("user-7f3a", b"alice@example.com")  # store blob in your DB
shredder.decrypt("user-7f3a", blob)  # b"alice@example.com"

shredder.shred("user-7f3a")  # right to erasure
shredder.decrypt("user-7f3a", blob)  # raises SubjectShredded
```

For local development, swap `KmsKeyProvider` for `LocalKeyProvider(os.urandom(32))`.

## Example: a hotel erases a guest

[`examples/hotel_guest_erasure.py`](examples/hotel_guest_erasure.py) walks through a real scenario with sample guests:

1. Guests book rooms. **Name, email and phone** are encrypted per guest; dates and prices stay plain for reporting.
2. A **nightly backup** is taken.
3. Anna asks to be forgotten, so **one key is destroyed**. No rows or backups are edited.
4. Anna is erased in the **live database** and in the **restored backup**. Other guests are untouched.
5. **Revenue reports still add up**, with Anna's stay counted anonymously.

```bash
python examples/hotel_guest_erasure.py
```

```
=== 6. Someone restores last night's backup ===
  [erased]       [erased]                   2026-03-02  3 nights   420.00 EUR
  Lukas Becker   lukas.becker@example.com   2026-03-05  1 nights   129.00 EUR
  Priya Sharma   priya.sharma@example.com   2026-03-07  5 nights   815.50 EUR
```

## Design decisions

1. **AES-256-GCM** for data and for local key wrapping: authenticated, so tampering is detected.
2. **Subject ID is bound as associated data.** Alice's ciphertext cannot be decrypted under Bob's key, even if someone swaps rows.
3. **KMS encryption context** carries the subject ID, so every unwrap is checked by KMS and **logged in CloudTrail per subject**.
4. **Race-safe key creation.** `put_if_absent` makes two concurrent first writes agree on one key.
5. **`secure_delete`** is on for SQLite, so a shredded key's bytes are overwritten in the database file.
6. **Pluggable by protocol.** `KeyProvider` and `KeyStore` are small `typing.Protocol`s: write a Postgres store or a Vault provider without touching the core.

## Ciphertext format (v1)

```
| 0x01 (1 byte) | nonce (12 bytes) | AES-GCM ciphertext + 16-byte tag |
  AAD = UTF-8 subject ID
```

The format is fixed so other languages (a Ruby gem is planned) can read the same data.

## Limitations

1. **Use opaque subject IDs** (UUIDs), never emails: the ID is stored in clear and sent to CloudTrail.
2. **Keep the key store out of long-lived backups.** If an old backup of the key store survives, the "erased" data does too.
3. Python cannot reliably wipe memory, so a data key may linger in RAM until garbage-collected.
4. Every call unwraps the key (one KMS request). Add caching if latency or cost matters, and note that a cached key survives `shred()` until it expires.
5. SSDs and filesystems can keep remnants of deleted blocks. `secure_delete` helps but is not a forensic guarantee.
6. **Encrypted fields can't be queried directly**: each encryption uses a fresh nonce, so `WHERE email = ...` never matches. Query by plain columns (IDs, dates), or add a blind index (a truncated HMAC of the normalised value) for exact-match lookups.
7. **Rotate the master key with KMS automatic rotation**: it keeps the key ID and old key versions, so nothing needs re-encrypting. Pointing the alias at a *new* KMS key breaks unwrapping of existing keys until they are re-wrapped (KMS `ReEncrypt`). **Deleting the old KMS key erases every subject.**

## Development

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[aws,dev]"
pre-commit install
pytest
```

CI runs **ruff** (including the bandit security rules), **pytest** on Python 3.10–3.14, **pip-audit** on the runtime dependencies, and **gitleaks** for committed secrets.

## License

MIT
