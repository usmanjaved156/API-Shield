"""Thread-safe deterministic in-memory SEPA Ledger store for CI & load testing."""

from __future__ import annotations

import hashlib
import threading
import uuid
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Literal


def utc_iso_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def hash_password(password: str, salt: str = "euroshield-static-ci-salt-2026") -> str:
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        50_000,
    ).hex()


@dataclass(frozen=True)
class UserRecord:
    user_id: str
    email: str
    full_name: str
    password_hash: str
    role: Literal["customer", "admin"]
    primary_account_id: str | None


@dataclass
class AccountRecord:
    account_id: str
    owner_user_id: str
    owner_name: str
    iban: str
    bic: str
    currency: Literal["EUR"]
    balance: float
    status: Literal["ACTIVE", "FROZEN"]
    updated_at: str


@dataclass
class TransferRecord:
    transfer_id: str
    source_account_id: str
    owner_user_id: str
    recipient_iban: str
    recipient_name: str
    amount: float
    currency: Literal["EUR"]
    reference: str
    status: Literal["PENDING", "SETTLED", "CANCELLED"]
    idempotency_key: str | None
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class AuditRecord:
    event_id: str
    actor_user_id: str
    action: str
    resource_id: str
    outcome: Literal["SUCCESS", "DENIED"]
    timestamp: str


# Precompute deterministic password hashes once at import time for fast load-test auth
_ALICE_HASH = hash_password("EuroShield!Alice2026")
_BOB_HASH = hash_password("EuroShield!Bob2026")
_ADMIN_HASH = hash_password("EuroShield!Admin2026")


class LedgerStore:
    """Thread-safe SEPA banking ledger supporting concurrent JMeter load threads."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.users_by_email: dict[str, UserRecord] = {}
        self.users_by_id: dict[str, UserRecord] = {}
        self.accounts: dict[str, AccountRecord] = {}
        self.transfers: dict[str, TransferRecord] = {}
        self.idempotency_index: dict[tuple[str, str], str] = {}
        self.audit_logs: list[AuditRecord] = []
        self.reset()

    def reset(self) -> None:
        """Reset state to deterministic baseline before CI or Newman/JMeter suites."""
        with self._lock:
            now = utc_iso_now()
            seeded_users = [
                UserRecord(
                    user_id="USR-1001",
                    email="customer.alice@euroshield.eu",
                    full_name="Alice Lindemann",
                    password_hash=_ALICE_HASH,
                    role="customer",
                    primary_account_id="ACC-DE-1001",
                ),
                UserRecord(
                    user_id="USR-1002",
                    email="customer.bob@euroshield.eu",
                    full_name="Bob Becker",
                    password_hash=_BOB_HASH,
                    role="customer",
                    primary_account_id="ACC-DE-1002",
                ),
                UserRecord(
                    user_id="USR-9000",
                    email="auditor.admin@euroshield.eu",
                    full_name="Clara Hartmann (BaFin Compliance)",
                    password_hash=_ADMIN_HASH,
                    role="admin",
                    primary_account_id=None,
                ),
            ]
            self.users_by_email = {u.email: u for u in seeded_users}
            self.users_by_id = {u.user_id: u for u in seeded_users}

            # Generous EUR balance so 500+ concurrent JMeter micro-transfers never exhaust balance
            self.accounts = {
                "ACC-DE-1001": AccountRecord(
                    account_id="ACC-DE-1001",
                    owner_user_id="USR-1001",
                    owner_name="Alice Lindemann",
                    iban="DE89370400440532013000",
                    bic="COBADEFFXXX",
                    currency="EUR",
                    balance=250_000.00,
                    status="ACTIVE",
                    updated_at=now,
                ),
                "ACC-DE-1002": AccountRecord(
                    account_id="ACC-DE-1002",
                    owner_user_id="USR-1002",
                    owner_name="Bob Becker",
                    iban="DE44500105175407324931",
                    bic="INGDDEFFXXX",
                    currency="EUR",
                    balance=84_500.00,
                    status="ACTIVE",
                    updated_at=now,
                ),
            }

            self.transfers = {
                "TRF-SEED-0001": TransferRecord(
                    transfer_id="TRF-SEED-0001",
                    source_account_id="ACC-DE-1001",
                    owner_user_id="USR-1001",
                    recipient_iban="DE44500105175407324931",
                    recipient_name="Bob Becker Consulting",
                    amount=450.00,
                    currency="EUR",
                    reference="Initial Seeded SEPA Settlement",
                    status="SETTLED",
                    idempotency_key="seed-idem-0001",
                    created_at=now,
                    updated_at=now,
                ),
                "TRF-SEED-0002": TransferRecord(
                    transfer_id="TRF-SEED-0002",
                    source_account_id="ACC-DE-1002",
                    owner_user_id="USR-1002",
                    recipient_iban="DE89370400440532013000",
                    recipient_name="Alice Lindemann Studio",
                    amount=180.00,
                    currency="EUR",
                    reference="Bob Private SEPA Receipt",
                    status="PENDING",
                    idempotency_key="seed-idem-0002",
                    created_at=now,
                    updated_at=now,
                ),
            }
            self.idempotency_index = {
                ("USR-1001", "seed-idem-0001"): "TRF-SEED-0001",
                ("USR-1002", "seed-idem-0002"): "TRF-SEED-0002",
            }
            self.audit_logs = [
                AuditRecord(
                    event_id="AUD-0001",
                    actor_user_id="SYSTEM",
                    action="LEDGER_INITIALIZED",
                    resource_id="ALL",
                    outcome="SUCCESS",
                    timestamp=now,
                )
            ]

    def record_audit(
        self,
        actor_user_id: str,
        action: str,
        resource_id: str,
        outcome: Literal["SUCCESS", "DENIED"],
    ) -> None:
        with self._lock:
            entry = AuditRecord(
                event_id=f"AUD-{uuid.uuid4().hex[:8].upper()}",
                actor_user_id=actor_user_id,
                action=action,
                resource_id=resource_id,
                outcome=outcome,
                timestamp=utc_iso_now(),
            )
            self.audit_logs.append(entry)
            if len(self.audit_logs) > 500:
                self.audit_logs = self.audit_logs[-500:]

    def authenticate(self, email: str, password: str) -> UserRecord | None:
        user = self.users_by_email.get(email.strip().lower())
        if user is None:
            return None
        if hash_password(password) != user.password_hash:
            return None
        return user

    def get_user(self, user_id: str) -> UserRecord | None:
        return self.users_by_id.get(user_id)

    def list_accounts_for_user(self, user: UserRecord) -> list[AccountRecord]:
        with self._lock:
            if user.role == "admin":
                return [replace(acc) for acc in self.accounts.values()]
            return [
                replace(acc)
                for acc in self.accounts.values()
                if acc.owner_user_id == user.user_id
            ]

    def get_account(self, account_id: str) -> AccountRecord | None:
        with self._lock:
            acc = self.accounts.get(account_id)
            return replace(acc) if acc else None

    def create_transfer(
        self,
        *,
        user: UserRecord,
        source_account_id: str,
        recipient_iban: str,
        recipient_name: str,
        amount: float,
        currency: Literal["EUR"],
        reference: str,
        idempotency_key: str | None,
    ) -> tuple[TransferRecord, bool]:
        """Create SEPA transfer atomically. Returns (record, was_idempotent_replay)."""
        with self._lock:
            if idempotency_key:
                idem_lookup = (user.user_id, idempotency_key)
                existing_id = self.idempotency_index.get(idem_lookup)
                if existing_id and existing_id in self.transfers:
                    return replace(self.transfers[existing_id]), True

            account = self.accounts.get(source_account_id)
            if account is None:
                raise KeyError("ACCOUNT_NOT_FOUND")
            if account.status != "ACTIVE":
                raise ValueError("ACCOUNT_FROZEN")
            if account.balance < amount:
                raise ValueError("INSUFFICIENT_FUNDS")

            now = utc_iso_now()
            account.balance = round(account.balance - amount, 2)
            account.updated_at = now

            # Credit internal recipient account if IBAN belongs to EuroShield ledger
            for candidate in self.accounts.values():
                if (
                    candidate.iban == recipient_iban
                    and candidate.account_id != account.account_id
                ):
                    candidate.balance = round(candidate.balance + amount, 2)
                    candidate.updated_at = now
                    break

            transfer_id = f"TRF-{uuid.uuid4().hex[:10].upper()}"
            record = TransferRecord(
                transfer_id=transfer_id,
                source_account_id=source_account_id,
                owner_user_id=account.owner_user_id,
                recipient_iban=recipient_iban,
                recipient_name=recipient_name,
                amount=amount,
                currency=currency,
                reference=reference,
                status="PENDING",
                idempotency_key=idempotency_key,
                created_at=now,
                updated_at=now,
            )
            self.transfers[transfer_id] = record
            if idempotency_key:
                self.idempotency_index[(user.user_id, idempotency_key)] = transfer_id
            return replace(record), False

    def list_transfers_for_user(self, user: UserRecord) -> list[TransferRecord]:
        with self._lock:
            if user.role == "admin":
                return [replace(t) for t in self.transfers.values()]
            return [
                replace(t)
                for t in self.transfers.values()
                if t.owner_user_id == user.user_id
            ]

    def get_transfer(self, transfer_id: str) -> TransferRecord | None:
        with self._lock:
            record = self.transfers.get(transfer_id)
            return replace(record) if record else None

    def cancel_transfer(self, transfer_id: str, reason: str) -> TransferRecord:
        with self._lock:
            record = self.transfers.get(transfer_id)
            if record is None:
                raise KeyError("TRANSFER_NOT_FOUND")
            if record.status != "PENDING":
                raise ValueError(f"CANNOT_CANCEL_{record.status}")

            now = utc_iso_now()
            record.status = "CANCELLED"
            record.reference = f"{record.reference} [CANCELLED: {reason}]"[:140]
            record.updated_at = now

            source_acc = self.accounts.get(record.source_account_id)
            if source_acc:
                source_acc.balance = round(source_acc.balance + record.amount, 2)
                source_acc.updated_at = now

            return replace(record)

    def delete_cancelled_transfer(self, transfer_id: str) -> None:
        with self._lock:
            record = self.transfers.get(transfer_id)
            if record is None:
                raise KeyError("TRANSFER_NOT_FOUND")
            if record.status != "CANCELLED":
                raise ValueError("ONLY_CANCELLED_TRANSFERS_CAN_BE_DELETED")
            del self.transfers[transfer_id]

    def list_audit_logs(self) -> list[AuditRecord]:
        with self._lock:
            return list(reversed(self.audit_logs))


STORE = LedgerStore()
