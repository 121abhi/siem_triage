"""
SIEM Triage Environment Client

Usage (async):
    async with SIEMTriageEnv(base_url="ws://localhost:8000") as env:
        result = await env.reset(task_mode="easy")
        result = await env.step(SIEMTriageEnvAction(action_type="investigate_alert"))

Usage (sync — for notebooks/scripts):
    env = SIEMTriageEnv(base_url="ws://localhost:8000").sync()
    with env:
        result = env.reset(task_mode="easy")
        result = env.step(SIEMTriageEnvAction(action_type="investigate_alert"))
"""

from __future__ import annotations

from typing import Any

from openenv.core.env_client import EnvClient
from openenv.core.client_types import StepResult

from .models import (
    SIEMTriageEnvAction,
    SIEMTriageEnvObservation,
    SIEMTriageEnvState,
)


class SIEMTriageEnv(EnvClient[SIEMTriageEnvAction, SIEMTriageEnvObservation, SIEMTriageEnvState]):
    """
    Typed WebSocket client for the SIEM Triage environment.

    Implements the three required methods:
      _step_payload  — serialize action to JSON dict for the server
      _parse_result  — deserialize server response into StepResult
      _parse_state   — deserialize server state into SIEMTriageEnvState
    """

    def _step_payload(self, action: SIEMTriageEnvAction) -> dict:
        """Convert a SIEMTriageEnvAction to the JSON dict the server expects."""
        payload: dict[str, Any] = {
            "action_type": action.action_type,
        }

        # Only include optional fields when they have values
        if action.classification is not None:
            payload["classification"] = action.classification
        if action.severity is not None:
            payload["severity"] = action.severity
        if action.technique_id is not None:
            payload["technique_id"] = action.technique_id
        if action.report_text is not None:
            payload["report_text"] = action.report_text
        if action.query is not None:
            payload["query"] = action.query

        return payload

    def _parse_result(self, payload: dict) -> StepResult[SIEMTriageEnvObservation]:
        """Parse the server's JSON response into a typed StepResult."""
        # Server returns: {"observation": {...}, "reward": float, "done": bool}
        # Handle potential double-nesting from OpenEnv server
        obs_data = payload.get("observation", {})
        if isinstance(obs_data, dict) and "observation" in obs_data and "alert_id" in obs_data.get("observation", {}):
            obs_data = obs_data["observation"]

        obs = SIEMTriageEnvObservation(
            # Alert header
            alert_id=obs_data.get("alert_id", ""),
            alert_type=obs_data.get("alert_type", ""),
            source_ip=obs_data.get("source_ip", ""),
            destination_ip=obs_data.get("destination_ip", ""),
            timestamp=obs_data.get("timestamp", ""),
            severity_hint=obs_data.get("severity_hint", ""),
            raw_log=obs_data.get("raw_log", ""),
            # Progressive disclosure
            related_logs=obs_data.get("related_logs", []),
            asset_info=obs_data.get("asset_info", {}),
            threat_intel=obs_data.get("threat_intel", {}),
            correlated_events=obs_data.get("correlated_events", []),
            # Episode context
            task_mode=obs_data.get("task_mode", "easy"),
            step_count=obs_data.get("step_count", 0),
            steps_remaining=obs_data.get("steps_remaining", 5),
            legal_actions=obs_data.get("legal_actions", []),
            feedback=obs_data.get("feedback", ""),
            # RL signals
            reward=obs_data.get("reward", payload.get("reward", 0.0)),
            done=obs_data.get("done", payload.get("done", False)),
        )

        return StepResult(
            observation=obs,
            reward=float(payload.get("reward", obs.reward)),
            done=bool(payload.get("done", obs.done)),
        )

    def _parse_state(self, payload: dict) -> SIEMTriageEnvState:
        """Parse the server's state response into a typed SIEMTriageEnvState."""
        return SIEMTriageEnvState(
            ground_truth_classification=payload.get("ground_truth_classification", ""),
            ground_truth_severity=payload.get("ground_truth_severity", ""),
            ground_truth_technique=payload.get("ground_truth_technique", ""),
            ground_truth_report_keywords=payload.get("ground_truth_report_keywords", []),
            agent_classification=payload.get("agent_classification"),
            agent_severity=payload.get("agent_severity"),
            agent_technique=payload.get("agent_technique"),
            agent_report=payload.get("agent_report"),
            investigated=payload.get("investigated", False),
            logs_queried=payload.get("logs_queried", False),
            asset_checked=payload.get("asset_checked", False),
            threat_intel_checked=payload.get("threat_intel_checked", False),
            events_correlated=payload.get("events_correlated", False),
            task_mode=payload.get("task_mode", "easy"),
            cumulative_reward=payload.get("cumulative_reward", 0.0),
        )