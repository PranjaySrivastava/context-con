"""Login Agent: watches credential attempts, failure bursts, and IP/ASN changes."""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime, timedelta

from memory.schemas import ChannelEvent, RiskSignal
from memory.store import SharedMemoryStore

FAILED_EVENT_TYPES = frozenset({"login_failed", "credential_failure", "failed_login"})


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


class LoginAgent:
    """Detects suspicious login activity and writes risk signals to SharedMemoryStore."""

    def __init__(
        self,
        store: SharedMemoryStore,
        *,
        failure_burst_threshold: int = 5,
        failure_window_sec: int = 120,
    ) -> None:
        if failure_burst_threshold <= 0:
            raise ValueError("failure_burst_threshold must be positive")
        if failure_window_sec <= 0:
            raise ValueError("failure_window_sec must be positive")

        self._store = store
        self.failure_burst_threshold = failure_burst_threshold
        self.failure_window_sec = failure_window_sec

        self._failed_attempts: dict[str, list[datetime]] = defaultdict(list)
        self._seen_ips: dict[str, set[str]] = defaultdict(set)
        self._seen_asns: dict[str, set[str]] = defaultdict(set)

    def process(self, event: ChannelEvent) -> list[RiskSignal]:
        """Analyze a login event, persist any detected risk signals, and return them."""
        if event.channel != "login":
            raise ValueError(f"LoginAgent only accepts channel='login', got '{event.channel}'")

        ts = _ensure_utc(event.timestamp)
        acct = event.account_id
        emitted: list[RiskSignal] = []

        # Read shared memory context: device history & confirmed attacker patterns
        device_signals = self._store.query_raw_signals(
            account_id=acct,
            channel="device",
            now=ts,
        )
        pattern_hits = self._store.match_confirmed_patterns(event.entities)

        # 1. Credential failure burst check
        if event.event_type in FAILED_EVENT_TYPES:
            burst_signal = self._check_failure_burst(event, ts)
            if burst_signal is not None:
                emitted.append(burst_signal)

        # 2. IP / ASN change check
        network_signal = self._check_ip_asn_change(
            event, ts, device_signal_count=len(device_signals)
        )
        if network_signal is not None:
            emitted.append(network_signal)

        # 3. Known attacker pattern match ("have we seen this before?")
        if pattern_hits:
            emitted.append(
                RiskSignal(
                    account_id=acct,
                    channel="login",
                    signal_type="known_attacker_match",
                    severity=0.90,
                    timestamp=ts,
                    entities=dict(event.entities),
                    evidence={
                        "matched_pattern_ids": [p.pattern_id for p in pattern_hits],
                        "matched_pattern_types": sorted({p.pattern_type for p in pattern_hits}),
                        "event_type": event.event_type,
                    },
                )
            )

        # Record observed network identifiers after comparison
        ip = event.entities.get("ip")
        asn = event.entities.get("asn")
        if ip:
            self._seen_ips[acct].add(ip)
        if asn:
            self._seen_asns[acct].add(asn)

        for sig in emitted:
            self._store.write_raw_signal(sig)

        return emitted

    def _check_failure_burst(self, event: ChannelEvent, ts: datetime) -> RiskSignal | None:
        acct = event.account_id
        cutoff = ts - timedelta(seconds=self.failure_window_sec)
        recent = [t for t in self._failed_attempts[acct] if t >= cutoff]
        recent.append(ts)
        self._failed_attempts[acct] = recent

        count = len(recent)
        if count < self.failure_burst_threshold:
            return None

        severity = min(0.95, round(0.55 + 0.05 * (count - self.failure_burst_threshold), 2))
        return RiskSignal(
            account_id=acct,
            channel="login",
            signal_type="credential_burst",
            severity=severity,
            timestamp=ts,
            entities=dict(event.entities),
            evidence={
                "failed_attempts": count,
                "window_sec": self.failure_window_sec,
                "event_type": event.event_type,
            },
        )

    def _check_ip_asn_change(
        self,
        event: ChannelEvent,
        ts: datetime,
        *,
        device_signal_count: int,
    ) -> RiskSignal | None:
        acct = event.account_id
        ip = event.entities.get("ip")
        asn = event.entities.get("asn")

        prev_ips = self._seen_ips[acct]
        prev_asns = self._seen_asns[acct]

        ip_changed = bool(ip and prev_ips and ip not in prev_ips)
        asn_changed = bool(asn and prev_asns and asn not in prev_asns)

        if not (ip_changed or asn_changed):
            return None

        severity = 0.45
        if asn_changed:
            severity += 0.10
        if device_signal_count > 0:
            severity += 0.15
        severity = min(0.95, round(severity, 2))

        return RiskSignal(
            account_id=acct,
            channel="login",
            signal_type="ip_asn_change",
            severity=severity,
            timestamp=ts,
            entities=dict(event.entities),
            evidence={
                "previous_ips": sorted(prev_ips),
                "previous_asns": sorted(prev_asns),
                "new_ip": ip,
                "new_asn": asn,
                "ip_changed": ip_changed,
                "asn_changed": asn_changed,
                "device_signal_count": device_signal_count,
            },
        )
