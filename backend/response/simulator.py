"""
P6 LabPolicySimulator — Deterministic Application-Level Virtual Policy Simulator.

Security Boundaries:
- Operates EXCLUSIVELY on CaptureSession records with capture_source = 'synthetic_lab'.
- Enforces capture_session isolation and synchronous TTL checks on every evaluation.
- Never invokes OS, firewall, netsh, PowerShell, Npcap, subprocess, or raw socket APIs.
- Never suppresses detections or modifies the pinned supervised ML model.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any, Dict, Optional

from django.utils import timezone

from network.models import CaptureSession, CaptureSource
from .models import (
    LabSimulationEvent,
    ResponseLifecycleState,
    SimulationOutcome,
    SupportedResponseAction,
    ThreatResponseAction,
)
from .services import RESPONSE_POLICY_VERSION, ResponseProvenanceError, SIMULATION_DISCLAIMER


class LabPolicySimulator:
    """Deterministic virtual policy simulator scoped to explicit synthetic_lab sessions."""

    @staticmethod
    def evaluate_event(
        capture_session: Optional[CaptureSession],
        *,
        source_ip: str = "",
        flow_uuid: str = "",
        event_ref: str = "",
    ) -> Dict[str, Any]:
        if capture_session is None:
            raise ResponseProvenanceError("LabPolicySimulator requires an explicit CaptureSession.")
        if capture_session.capture_source != CaptureSource.SYNTHETIC_LAB:
            raise ResponseProvenanceError(
                f"LabPolicySimulator rejected capture_source '{capture_session.capture_source}'. "
                "Native Npcap and non-synthetic sessions cannot enter the simulator."
            )

        now = timezone.now()
        clean_ip = str(source_ip or "").strip()
        clean_flow = str(flow_uuid or "").strip()
        clean_ref = str(event_ref or "").strip()

        active_rules = ThreatResponseAction.objects.filter(
            capture_session=capture_session,
            state=ResponseLifecycleState.SIMULATED,
        ).order_by("executed_at", "id")

        matched_rule: Optional[ThreatResponseAction] = None
        outcome = SimulationOutcome.ALLOWED

        for rule in active_rules:
            # Synchronous TTL enforcement (independent of background cleanup tasks)
            if rule.expires_at is not None and now >= rule.expires_at:
                rule.state = ResponseLifecycleState.EXPIRED
                rule.expired_at = now
                rule.save(update_fields=["state", "expired_at"])
                LabSimulationEvent.objects.create(
                    response_action=rule,
                    session_id=capture_session.session_id,
                    event_ref=clean_ref,
                    source_ip=clean_ip,
                    flow_uuid=clean_flow,
                    simulated_outcome=SimulationOutcome.RULE_EXPIRED,
                    metadata={"policy_version": RESPONSE_POLICY_VERSION},
                )
                continue

            if rule.target_type == "source_ip" and clean_ip and rule.target_value == clean_ip:
                matched_rule = rule
            elif rule.target_type == "flow_uuid" and clean_flow and rule.target_value == clean_flow:
                matched_rule = rule
            else:
                continue

            if rule.action_type == SupportedResponseAction.SIMULATE_BLOCK_SOURCE:
                outcome = SimulationOutcome.SIMULATED_BLOCKED
            elif rule.action_type == SupportedResponseAction.SIMULATE_QUARANTINE_FLOW:
                outcome = SimulationOutcome.SIMULATED_QUARANTINED
            elif rule.action_type == SupportedResponseAction.SIMULATE_RATE_LIMIT_SOURCE:
                window_start = now - timedelta(seconds=rule.rate_limit_window_seconds)
                recent_count = LabSimulationEvent.objects.filter(
                    response_action=rule,
                    session_id=capture_session.session_id,
                    source_ip=clean_ip,
                    created_at__gte=window_start,
                ).count()
                outcome = (
                    SimulationOutcome.SIMULATED_RATE_LIMITED
                    if recent_count >= rule.rate_limit_max_events
                    else SimulationOutcome.ALLOWED
                )
            elif rule.action_type == SupportedResponseAction.SIMULATE_MONITOR_ONLY:
                outcome = SimulationOutcome.MONITORED
            break

        if matched_rule is not None:
            LabSimulationEvent.objects.create(
                response_action=matched_rule,
                session_id=capture_session.session_id,
                event_ref=clean_ref,
                source_ip=clean_ip,
                flow_uuid=clean_flow,
                simulated_outcome=outcome,
                metadata={
                    "action_type": matched_rule.action_type,
                    "policy_version": RESPONSE_POLICY_VERSION,
                },
            )

        return {
            "disclaimer": SIMULATION_DISCLAIMER,
            "session_id": capture_session.session_id,
            "capture_source": capture_session.capture_source,
            "source_ip": clean_ip,
            "flow_uuid": clean_flow,
            "simulated_outcome": outcome,
            "matched_action_id": matched_rule.id if matched_rule else None,
            "matched_action_type": matched_rule.action_type if matched_rule else None,
        }
