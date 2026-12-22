"""Shared Pydantic v2 schemas for Trail's dual-datapack memory and agent pipeline."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field

ChannelName = Literal["login", "device", "support_reset", "transaction"]
TakeoverStage = Literal["benign", "recon", "takeover_in_progress", "draining_imminent"]
StepUpAction = Literal["allow", "challenge", "block"]


def utc_now() -> datetime:
    """Return current UTC timestamp."""
    return datetime.now(timezone.utc)


class ChannelEvent(BaseModel):
    """Normalized incoming event from a channel or simulator."""

    event_id: str = Field(default_factory=lambda: f"evt_{uuid4().hex[:12]}")
    account_id: str = Field(..., min_length=1)
    channel: ChannelName
    event_type: str = Field(..., min_length=1)
    timestamp: datetime = Field(default_factory=utc_now)
    entities: dict[str, str] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)


class RiskSignal(BaseModel):
    """Risk-only signal written by channel agents to the `raw_signals` datapack."""

    signal_id: str = Field(default_factory=lambda: f"sig_{uuid4().hex[:12]}")
    account_id: str = Field(..., min_length=1)
    channel: ChannelName
    signal_type: str = Field(..., min_length=1)
    severity: float = Field(..., ge=0.0, le=1.0)
    timestamp: datetime = Field(default_factory=utc_now)
    entities: dict[str, str] = Field(default_factory=dict)
    evidence: dict[str, Any] = Field(default_factory=dict)


RawSignal = RiskSignal


class ConfirmedPattern(BaseModel):
    """Persistent pattern written only when an analyst confirms an ATO or fraud ring."""

    pattern_id: str = Field(default_factory=lambda: f"pat_{uuid4().hex[:12]}")
    pattern_type: str = Field(..., min_length=1)
    indicators: dict[str, str] = Field(default_factory=dict)
    sequence_signature: list[str] = Field(default_factory=list)
    confirmed_by: str = Field(..., min_length=1)
    notes: str = ""
    confirmed_at: datetime = Field(default_factory=utc_now)


class CorrelatorAssessment(BaseModel):
    """Cross-channel trail score and takeover stage produced by the Correlator."""

    account_id: str = Field(..., min_length=1)
    trail_score: float = Field(..., ge=0.0, le=1.0)
    stage: TakeoverStage
    contributing_signal_ids: list[str] = Field(default_factory=list)
    channels_involved: list[ChannelName] = Field(default_factory=list)
    confirmed_pattern_hits: list[str] = Field(default_factory=list)
    ring_propagated: bool = False
    assessed_at: datetime = Field(default_factory=utc_now)


class StepUpDecision(BaseModel):
    """Auditable response decision emitted by the Step-Up agent."""

    decision_id: str = Field(default_factory=lambda: f"dec_{uuid4().hex[:12]}")
    account_id: str = Field(..., min_length=1)
    action: StepUpAction
    playbook_rule_id: str = Field(..., min_length=1)
    reason: str = Field(..., min_length=1)
    contributing_signal_ids: list[str] = Field(default_factory=list)
    decided_at: datetime = Field(default_factory=utc_now)
