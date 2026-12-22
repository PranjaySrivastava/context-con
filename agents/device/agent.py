"""Device Agent: watches new fingerprints and device reuse across accounts."""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime

from memory.schemas import ChannelEvent, RiskSignal
from memory.store import SharedMemoryStore


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


class DeviceAgent:
    """Detects new device fingerprints and cross-account device reuse."""

    def __init__(self, store: SharedMemoryStore) -> None:
        self._store = store
        self._account_devices: dict[str, set[str]] = defaultdict(set)
        self._device_accounts: dict[str, set[str]] = defaultdict(set)

    def process(self, event: ChannelEvent) -> list[RiskSignal]:
        """Analyze a device event, persist any risk signals to shared memory, and return them."""
        if event.channel != "device":
            raise ValueError(f"DeviceAgent only accepts channel='device', got '{event.channel}'")

        fp = event.entities.get("device_fingerprint")
        if not fp:
            return []

        ts = _ensure_utc(event.timestamp)
        acct = event.account_id
        emitted: list[RiskSignal] = []

        # Read device history & confirmed patterns from shared memory
        prior_memory_signals = self._store.query_raw_signals(channel="device", now=ts)
        memory_linked_accounts = {
            sig.account_id
            for sig in prior_memory_signals
            if sig.entities.get("device_fingerprint") == fp and sig.account_id != acct
        }
        memory_account_fps = {
            sig.entities["device_fingerprint"]
            for sig in prior_memory_signals
            if sig.account_id == acct and sig.entities.get("device_fingerprint")
        }
        pattern_hits = self._store.match_confirmed_patterns({"device_fingerprint": fp})

        known_account_fps = self._account_devices[acct] | memory_account_fps
        other_accounts = (self._device_accounts[fp] - {acct}) | memory_linked_accounts

        # 1. New device fingerprint for an account with established device history
        if known_account_fps and fp not in known_account_fps:
            emitted.append(
                RiskSignal(
                    account_id=acct,
                    channel="device",
                    signal_type="new_device_fingerprint",
                    severity=0.45,
                    timestamp=ts,
                    entities=dict(event.entities),
                    evidence={
                        "new_device_fingerprint": fp,
                        "previous_device_count": len(known_account_fps),
                        "event_type": event.event_type,
                    },
                )
            )

        # 2. Device reuse across multiple accounts (feeds fraud_ring/ graph linkage)
        if other_accounts:
            linked_sorted = sorted(other_accounts)
            severity = min(0.95, round(0.65 + 0.10 * max(0, len(linked_sorted) - 1), 2))
            emitted.append(
                RiskSignal(
                    account_id=acct,
                    channel="device",
                    signal_type="device_reuse_across_accounts",
                    severity=severity,
                    timestamp=ts,
                    entities=dict(event.entities),
                    evidence={
                        "device_fingerprint": fp,
                        "linked_accounts": linked_sorted,
                        "linked_account_count": len(linked_sorted),
                        "total_accounts_seen": len(linked_sorted) + 1,
                        "event_type": event.event_type,
                    },
                )
            )

        # 3. Known compromised device fingerprint in confirmed_patterns
        if pattern_hits:
            emitted.append(
                RiskSignal(
                    account_id=acct,
                    channel="device",
                    signal_type="known_compromised_device",
                    severity=0.90,
                    timestamp=ts,
                    entities=dict(event.entities),
                    evidence={
                        "device_fingerprint": fp,
                        "matched_pattern_ids": [p.pattern_id for p in pattern_hits],
                        "matched_pattern_types": sorted({p.pattern_type for p in pattern_hits}),
                    },
                )
            )

        # Update device-to-account history after evaluation
        self._account_devices[acct].add(fp)
        self._device_accounts[fp].add(acct)

        for sig in emitted:
            self._store.write_raw_signal(sig)

        return emitted
