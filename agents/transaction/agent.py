"""Transaction Agent: watches small test payments, payee changes, and velocity."""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime, timedelta

from memory.schemas import ChannelEvent, RiskSignal
from memory.store import SharedMemoryStore

PAYEE_CHANGE_EVENT_TYPES = frozenset({"payee_change", "payee_added", "new_payee"})


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


class TransactionAgent:
    """Detects payment anomalies using the account's cross-channel risk trail."""

    def __init__(
        self,
        store: SharedMemoryStore,
        *,
        test_payment_max_amount: float = 5.0,
        velocity_threshold: int = 4,
        velocity_window_sec: int = 300,
    ) -> None:
        if test_payment_max_amount <= 0:
            raise ValueError("test_payment_max_amount must be positive")
        if velocity_threshold <= 0:
            raise ValueError("velocity_threshold must be positive")
        if velocity_window_sec <= 0:
            raise ValueError("velocity_window_sec must be positive")

        self._store = store
        self.test_payment_max_amount = test_payment_max_amount
        self.velocity_threshold = velocity_threshold
        self.velocity_window_sec = velocity_window_sec

        self._known_payees: dict[str, set[str]] = defaultdict(set)
        self._recent_txns: dict[str, list[datetime]] = defaultdict(list)

    def process(self, event: ChannelEvent) -> list[RiskSignal]:
        """Analyze a transaction event, persist any risk signals, and return them."""
        if event.channel != "transaction":
            raise ValueError(
                f"TransactionAgent only accepts channel='transaction', got '{event.channel}'"
            )

        ts = _ensure_utc(event.timestamp)
        acct = event.account_id
        emitted: list[RiskSignal] = []

        # Read existing cross-channel risk trail & confirmed patterns from shared memory
        prior_trail = self._store.query_raw_signals(account_id=acct, now=ts)
        prior_other_channels = sorted(
            {sig.channel for sig in prior_trail if sig.channel != "transaction"}
        )
        trail_boost = bool(prior_other_channels)
        pattern_hits = self._store.match_confirmed_patterns(event.entities)

        amount_raw = event.metadata.get("amount")
        amount = float(amount_raw) if isinstance(amount_raw, (int, float)) else None
        payee_id = event.entities.get("payee_id")

        # 1. Small test payment (micro-probe) check
        if amount is not None and 0 < amount <= self.test_payment_max_amount:
            severity = 0.45 + (0.20 if trail_boost else 0.0)
            emitted.append(
                RiskSignal(
                    account_id=acct,
                    channel="transaction",
                    signal_type="small_test_payment",
                    severity=min(0.95, round(severity, 2)),
                    timestamp=ts,
                    entities=dict(event.entities),
                    evidence={
                        "amount": amount,
                        "threshold": self.test_payment_max_amount,
                        "prior_risk_channels": prior_other_channels,
                        "event_type": event.event_type,
                    },
                )
            )

        # 2. Payee change / new payee check
        known_payees = self._known_payees[acct]
        is_explicit_change = event.event_type in PAYEE_CHANGE_EVENT_TYPES
        is_new_after_baseline = bool(payee_id and known_payees and payee_id not in known_payees)
        if is_explicit_change or is_new_after_baseline:
            severity = 0.50 + (0.15 if trail_boost else 0.0)
            emitted.append(
                RiskSignal(
                    account_id=acct,
                    channel="transaction",
                    signal_type="payee_change",
                    severity=min(0.95, round(severity, 2)),
                    timestamp=ts,
                    entities=dict(event.entities),
                    evidence={
                        "payee_id": payee_id,
                        "known_payee_count": len(known_payees),
                        "prior_risk_channels": prior_other_channels,
                        "event_type": event.event_type,
                    },
                )
            )

        # 3. Payment velocity spike check
        velocity_signal = self._check_velocity(event, ts, prior_other_channels)
        if velocity_signal is not None:
            emitted.append(velocity_signal)

        # 4. Known attacker / mule payee match in confirmed_patterns
        if pattern_hits:
            emitted.append(
                RiskSignal(
                    account_id=acct,
                    channel="transaction",
                    signal_type="known_mule_payee",
                    severity=0.90,
                    timestamp=ts,
                    entities=dict(event.entities),
                    evidence={
                        "payee_id": payee_id,
                        "matched_pattern_ids": [p.pattern_id for p in pattern_hits],
                        "matched_pattern_types": sorted({p.pattern_type for p in pattern_hits}),
                    },
                )
            )

        # Record observed payee after comparison
        if payee_id:
            self._known_payees[acct].add(payee_id)

        for sig in emitted:
            self._store.write_raw_signal(sig)

        return emitted

    def _check_velocity(
        self,
        event: ChannelEvent,
        ts: datetime,
        prior_other_channels: list[str],
    ) -> RiskSignal | None:
        acct = event.account_id
        cutoff = ts - timedelta(seconds=self.velocity_window_sec)
        recent = [t for t in self._recent_txns[acct] if t >= cutoff]
        recent.append(ts)
        self._recent_txns[acct] = recent

        count = len(recent)
        if count < self.velocity_threshold:
            return None

        severity = 0.60 + 0.05 * (count - self.velocity_threshold)
        if prior_other_channels:
            severity += 0.15
        return RiskSignal(
            account_id=acct,
            channel="transaction",
            signal_type="velocity_spike",
            severity=min(0.95, round(severity, 2)),
            timestamp=ts,
            entities=dict(event.entities),
            evidence={
                "transaction_count": count,
                "window_sec": self.velocity_window_sec,
                "prior_risk_channels": prior_other_channels,
                "event_type": event.event_type,
            },
        )
