"""Unit tests for Trail's dual-datapack SharedMemoryStore and schemas."""

from datetime import datetime, timedelta, timezone

import pytest
from memory.schemas import (
    ChannelEvent,
    ConfirmedPattern,
    CorrelatorAssessment,
    RawSignal,
    RiskSignal,
    StepUpDecision,
)
from memory.store import SharedMemoryStore


def test_raw_signal_write_query_and_ttl_purge() -> None:
    store = SharedMemoryStore(raw_ttl_seconds=3600)
    now = datetime.now(timezone.utc)

    old_sig = RiskSignal(
        account_id="acc_1",
        channel="login",
        signal_type="credential_burst",
        severity=0.4,
        timestamp=now - timedelta(minutes=30),
        entities={"ip": "198.51.100.10"},
    )
    fresh_sig = RawSignal(
        account_id="acc_1",
        channel="device",
        signal_type="new_device_fingerprint",
        severity=0.5,
        timestamp=now - timedelta(minutes=10),
        entities={"device_fingerprint": "dev_xyz"},
    )

    store.write_raw_signal(old_sig)
    store.write_raw_signal(fresh_sig)
    assert store.raw_signal_count == 2

    # Advance clock by 40 minutes: old_sig (70m old) expires, fresh_sig (50m old) remains
    later = now + timedelta(minutes=40)
    removed = store.purge_expired(now=later)
    assert removed == 1
    assert store.raw_signal_count == 1

    results = store.query_raw_signals(account_id="acc_1", channel="device", now=later)
    assert len(results) == 1
    assert results[0].signal_id == fresh_sig.signal_id


def test_confirmed_pattern_persistence_and_matching() -> None:
    store = SharedMemoryStore(raw_ttl_seconds=60)
    pattern = ConfirmedPattern(
        pattern_type="classic_ato",
        indicators={"ip": "203.0.113.42", "device_fingerprint": "dev_bad"},
        sequence_signature=["credential_burst", "new_device_fingerprint", "password_reset"],
        confirmed_by="analyst_alice",
        notes="Confirmed ATO cluster",
    )
    store.write_confirmed_pattern(pattern)

    # Even after raw_signals TTL expires, confirmed_patterns persist
    store.purge_expired(now=datetime.now(timezone.utc) + timedelta(days=30))
    assert store.confirmed_pattern_count == 1

    hits = store.match_confirmed_patterns({"ip": "203.0.113.42"})
    assert len(hits) == 1
    assert hits[0].pattern_id == pattern.pattern_id
    assert store.match_confirmed_patterns({"ip": "192.0.2.1"}) == []


def test_confirmed_pattern_requires_non_empty_analyst() -> None:
    store = SharedMemoryStore()
    with pytest.raises(ValueError):
        store.write_confirmed_pattern(
            ConfirmedPattern(
                pattern_type="ato",
                indicators={"ip": "203.0.113.1"},
                confirmed_by="   ",
            )
        )


def test_shared_schemas_instantiate_cleanly() -> None:
    evt = ChannelEvent(
        account_id="acc_2",
        channel="transaction",
        event_type="small_test_payment",
        entities={"payee_id": "pay_99"},
    )
    assessment = CorrelatorAssessment(
        account_id="acc_2",
        trail_score=0.72,
        stage="takeover_in_progress",
        channels_involved=["login", "transaction"],
    )
    decision = StepUpDecision(
        account_id="acc_2",
        action="challenge",
        playbook_rule_id="PB-ATO-002",
        reason="Multi-channel probe detected",
    )
    assert evt.account_id == "acc_2"
    assert assessment.stage == "takeover_in_progress"
    assert decision.action == "challenge"
