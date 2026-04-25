"""
Data models for the Siem Triage Env Environment.

The siem_triage_env environment is a simple test environment that echoes back messages.
"""
from __future__ import annotations

from enum import Enum
from typing import Any

from openenv.core.env_server.types import Action, Observation, State
from pydantic import Field

class TaskMode(str, Enum):
    """Difficulty level - controls which actions are available & how reward is computed"""
    EASY = "easy"
    MEDIUM = "medium"
    HARD = "hard"

class ActionType(str, Enum):
    """All possible SOC analyst actions."""
    # Investigation actions (reveal hidden information)
    INVESTIGATE_ALERT = "investigate_alert"
    QUERY_LOGS = "query_logs"
    CHECK_ASSET = "check_asset"
    CHECK_THREAT_INTEL = "check_threat_intel"
    CORRELATE_EVENTS = "correlate_events"
    # Decision actions (agent commits a judgment)
    CLASSIFY = "classify"             # true_positive | false_positive
    ASSIGN_SEVERITY = "assign_severity"  # critical | high | medium | low
    IDENTIFY_TECHNIQUE = "identify_technique"  # MITRE ATT&CK technique id
    ASSESS_IMPACT = "assess_impact"
    WRITE_REPORT = "write_report"
    ESCALATE = "escalate"
    CLOSE_ALERT = "close_alert"
    SUBMIT = "submit"
    SKIP = "skip"

class Classification(str, Enum):
    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"

class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

# Action - what the agent sends each step

class SIEMTriageEnvAction(Action):
    """
    A single action taken by the SOC analyst agent.
 
    The action_type determines which optional fields are relevant:
      - CLASSIFY           → classification
      - ASSIGN_SEVERITY    → severity
      - IDENTIFY_TECHNIQUE → technique_id
      - WRITE_REPORT       → report_text
      - QUERY_LOGS / CHECK_THREAT_INTEL → query (optional filter)
    """
 
    action_type: str = Field(
        default="investigate_alert",
        description="The type of action to take (see ActionType enum)",
    )
 
    # Optional payload — only relevant for specific action types
    classification: str | None = Field(
        default=None,
        description="true_positive or false_positive (for CLASSIFY action)",
    )
    severity: str | None = Field(
        default=None,
        description="critical / high / medium / low (for ASSIGN_SEVERITY action)",
    )
    technique_id: str | None = Field(
        default=None,
        description="MITRE ATT&CK technique id e.g. T1046 (for IDENTIFY_TECHNIQUE action)",
    )
    report_text: str | None = Field(
        default=None,
        description="Incident report text (for WRITE_REPORT action)",
    )
    query: str | None = Field(
        default=None,
        description="Optional search query (for QUERY_LOGS / CHECK_THREAT_INTEL)",
    )
 
 
# ---------------------------------------------------------------------------
# Observation  — what the agent sees each step
# ---------------------------------------------------------------------------
 
class SIEMTriageEnvObservation(Observation):
    """
    Everything the agent can see at a given step.
 
    Key design: PARTIAL OBSERVABILITY
      - Alert header fields are always visible
      - related_logs, asset_info, threat_intel, correlated_events
        start EMPTY and only populate after the agent takes specific
        investigation actions (query_logs, check_asset, etc.)
    """
 
    # --- Alert header (always visible from step 0) ---
    alert_id: str = Field(default="", description="Unique alert identifier")
    alert_type: str = Field(default="", description="e.g. Port Scan, Brute Force, DDoS")
    source_ip: str = Field(default="", description="Source IP address from the alert")
    destination_ip: str = Field(default="", description="Destination IP address")
    timestamp: str = Field(default="", description="Alert timestamp ISO format")
    severity_hint: str = Field(
        default="",
        description="SIEM severity hint — may be WRONG, agent must verify",
    )
    raw_log: str = Field(default="", description="Raw log entry that triggered the alert")
 
    # --- Progressive disclosure (partial observability) ---
    related_logs: list[str] = Field(
        default_factory=list,
        description="Populated ONLY after agent calls query_logs",
    )
    asset_info: dict[str, Any] = Field(
        default_factory=dict,
        description="Populated ONLY after agent calls check_asset",
    )
    threat_intel: dict[str, Any] = Field(
        default_factory=dict,
        description="Populated ONLY after agent calls check_threat_intel",
    )
    correlated_events: list[str] = Field(
        default_factory=list,
        description="Populated ONLY after agent calls correlate_events",
    )
 
    # --- Episode context ---
    task_mode: str = Field(default="easy", description="easy / medium / hard")
    step_count: int = Field(default=0, description="Current step number")
    steps_remaining: int = Field(default=5, description="Steps left before timeout")
    legal_actions: list[str] = Field(
        default_factory=list,
        description="Actions the agent is allowed to take right now",
    )
    feedback: str = Field(
        default="",
        description="Human-readable feedback after each action",
    )
 
    # --- RL signals (embedded in observation per OpenEnv convention) ---
    reward: float = Field(default=0.0, description="Reward for the last action")
    done: bool = Field(default=False, description="Whether the episode is over")
 
 
# ---------------------------------------------------------------------------
# State  — internal ground truth, NOT exposed to the agent
# ---------------------------------------------------------------------------
 
class SIEMTriageEnvState(State):
    """
    Full internal state including ground-truth labels.
    Used by the environment for reward computation.
    The agent never sees this directly.
    """
 
    # Ground truth labels (loaded from alerts.json)
    ground_truth_classification: str = Field(
        default="false_positive",
        description="Correct answer: true_positive or false_positive",
    )
    ground_truth_severity: str = Field(
        default="low",
        description="Correct severity: critical / high / medium / low",
    )
    ground_truth_technique: str = Field(
        default="",
        description="Correct MITRE ATT&CK technique id (e.g. T1046)",
    )
    ground_truth_report_keywords: list[str] = Field(
        default_factory=list,
        description="Keywords expected in the incident report",
    )
 
    # Agent's submitted decisions (filled during episode)
    agent_classification: str | None = Field(default=None)
    agent_severity: str | None = Field(default=None)
    agent_technique: str | None = Field(default=None)
    agent_report: str | None = Field(default=None)
 
    # Flags for what the agent has investigated (partial observability tracking)
    investigated: bool = Field(default=False)
    logs_queried: bool = Field(default=False)
    asset_checked: bool = Field(default=False)
    threat_intel_checked: bool = Field(default=False)
    events_correlated: bool = Field(default=False)
 
    # Task mode for this episode
    task_mode: str = Field(default="easy")
 
    # Running reward accumulator
    cumulative_reward: float = Field(default=0.0)