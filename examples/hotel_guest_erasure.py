"""A hotel erases a guest under GDPR Article 17, including from last night's backup.

Run: python examples/hotel_guest_erasure.py
"""

import os
import sqlite3
import tempfile
import uuid
from pathlib import Path

from crypto_shred import LocalKeyProvider, Shredder, SQLiteKeyStore, SubjectShredded

GUESTS = [
    # name, email, phone, check-in, nights, total EUR
    ("Anna Schmidt", "anna.schmidt@example.com", "+49 151 0000001", "2026-03-02", 3, 420.00),
    ("Lukas Becker", "lukas.becker@example.com", "+49 151 0000002", "2026-03-05", 1, 129.00),
    ("Priya Sharma", "priya.sharma@example.com", "+44 7700 900003", "2026-03-07", 5, 815.50),
]


def step(title: str) -> None:
    print(f"\n=== {title} ===")


def reveal(shredder: Shredder, guest_id: str, blob: bytes) -> str:
    try:
        return shredder.decrypt(guest_id, blob).decode()
    except SubjectShredded:
        return "[erased]"


def show_guests(db: sqlite3.Connection, shredder: Shredder) -> list[str]:
    """Prints the front-desk view of every guest and returns the names it could read."""
    rows = db.execute("SELECT guest_id, name, email, check_in, nights, total_eur FROM guests")
    names = []
    for guest_id, name, email, check_in, nights, total in rows:
        name, email = reveal(shredder, guest_id, name), reveal(shredder, guest_id, email)
        names.append(name)
        print(f"  {name:<14} {email:<26} {check_in}  {nights} nights  {total:>7.2f} EUR")
    return names


def total_revenue(db: sqlite3.Connection) -> float:
    return db.execute("SELECT SUM(total_eur) FROM guests").fetchone()[0]


def main(workdir: Path) -> None:
    # Keys live apart from the hotel database and are left out of its backups.
    shredder = Shredder(LocalKeyProvider(os.urandom(32)), SQLiteKeyStore(str(workdir / "keys.db")))
    hotel = sqlite3.connect(workdir / "hotel.db")
    hotel.execute(
        "CREATE TABLE guests (guest_id TEXT PRIMARY KEY, name BLOB, email BLOB, phone BLOB,"
        " check_in TEXT, nights INTEGER, total_eur REAL)"
    )

    step("1. Guests book rooms; personal data is encrypted with each guest's own key")
    guest_ids = {}
    for name, email, phone, check_in, nights, total in GUESTS:
        guest_id = guest_ids[name] = str(uuid.uuid4())
        hotel.execute(
            "INSERT INTO guests VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                guest_id,
                shredder.encrypt(guest_id, name.encode()),
                shredder.encrypt(guest_id, email.encode()),
                shredder.encrypt(guest_id, phone.encode()),
                check_in,
                nights,
                total,
            ),
        )
    hotel.commit()
    show_guests(hotel, shredder)
    revenue_before = total_revenue(hotel)

    step("2. What the database file and its backups actually contain")
    anna_id = guest_ids["Anna Schmidt"]
    raw_email = hotel.execute("SELECT email FROM guests WHERE guest_id = ?", (anna_id,)).fetchone()
    print(f"  Anna's email column on disk: {raw_email[0].hex()[:48]}...")

    step("3. Nightly backup is taken")
    backup_path = workdir / "hotel-backup.db"
    backup = sqlite3.connect(backup_path)
    hotel.backup(backup)
    backup.close()
    print(f"  Saved {backup_path.name}; it can't be edited later (think S3 Object Lock).")

    step("4. Anna asks to be forgotten (GDPR Art. 17)")
    shredder.shred(anna_id)
    print("  Destroyed one key. No guest rows were touched, the backup was not touched.")

    step("5. Live database after erasure")
    names = show_guests(hotel, shredder)
    assert "Anna Schmidt" not in names
    assert {"Lukas Becker", "Priya Sharma"} <= set(names)

    step("6. Someone restores last night's backup")
    restored = sqlite3.connect(backup_path)
    assert "Anna Schmidt" not in show_guests(restored, shredder)
    print("  Anna stays erased: her data is in the backup, but her key is gone for good.")

    step("7. Finance reports still add up")
    revenue_after = total_revenue(hotel)
    assert revenue_after == revenue_before
    print(f"  Total revenue: {revenue_after:.2f} EUR (Anna's stay counted, anonymously)")

    restored.close()
    hotel.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        main(Path(tmp))
