"""Dual-datapack shared memory store (`raw_signals` TTL + `confirmed_patterns` persistent)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from memory.schemas import ChannelName, ConfirmedPattern, RiskSignal


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class SharedMemoryStore:
    """In-memory dual-datapack store enforcing strict separation between raw and confirmed data."""

    def __init__(self, raw_ttl_seconds: int = 86400) -> None:
        if raw_ttl_seconds <= 0:
            raise ValueError("raw_ttl_seconds must be positive")
        self.raw_ttl_seconds = raw_ttl_seconds
        self._raw_signals: list[RiskSignal] = []
        self._confirmed_patterns: list[ConfirmedPattern] = []

    def write_raw_signal(self, signal: RiskSignal) -> RiskSignal:
        """Store a risk signal in the short-retention `raw_signals` datapack."""
        self.purge_expired()
        self._raw_signals.append(signal)
        return signal

    def query_raw_signals(
        self,
        account_id: str | None = None,
        window_sec: int | None = None,
        channel: ChannelName | None = None,
        now: datetime | None = None,
    ) -> list[RiskSignal]:
        """Query non-expired raw signals filtered by account, time window, and/or channel."""
        ref_now = _ensure_utc(now) if now is not None else datetime.now(timezone.utc)
        self.purge_expired(now=ref_now)

        cutoff = ref_now - timedelta(seconds=window_sec) if window_sec is not None else None
        results: list[RiskSignal] = []
        for sig in self._raw_signals:
            if account_id is not None and sig.account_id != account_id:
                continue
            if channel is not None and sig.channel != channel:
                continue
            if cutoff is not None and _ensure_utc(sig.timestamp) < cutoff:
                continue
            results.append(sig)
        return results

    def purge_expired(self, now: datetime | None = None) -> int:
        """Remove `raw_signals` older than `raw_ttl_seconds` and return count removed."""
        ref_now = _ensure_utc(now) if now is not None else datetime.now(timezone.utc)
        cutoff = ref_now - timedelta(seconds=self.raw_ttl_seconds)
        before = len(self._raw_signals)
        self._raw_signals = [
            sig for sig in self._raw_signals if _ensure_utc(sig.timestamp) >= cutoff
        ]
        return before - len(self._raw_signals)

    def write_confirmed_pattern(self, pattern: ConfirmedPattern) -> ConfirmedPattern:
        """Persist an analyst-confirmed pattern into `confirmed_patterns`."""
        if not pattern.confirmed_by.strip():
            raise ValueError("confirmed_by must be a non-empty analyst identifier")
        self._confirmed_patterns.append(pattern)
        return pattern

    def match_confirmed_patterns(self, indicators: dict[str, str]) -> list[ConfirmedPattern]:
        """Return confirmed patterns sharing at least one non-empty indicator key/value."""
        if not indicators:
            return []
        matches: list[ConfirmedPattern] = []
        for pat in self._confirmed_patterns:
            for key, val in indicators.items():
                if val and pat.indicators.get(key) == val:
                    matches.append(pat)
                    break
        return matches

    @property
    def raw_signal_count(self) -> int:
        """Current number of active raw signals."""
        return len(self._raw_signals)

    @property
    def confirmed_pattern_count(self) -> int:
        """Current number of persisted confirmed patterns."""
        return len(self._confirmed_patterns)
