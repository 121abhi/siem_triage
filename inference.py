"""
inference.py — LLM Agent for SIEMTriageEnv (Enhanced)

Shows exactly what the agent decided vs what the ground truth was,
whether the agent correctly identified each alert, and tracks
accuracy metrics across episodes.

"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time

from openai import OpenAI
from dotenv import load_dotenv

try:
    from siem_triage_env.client import SIEMTriageEnv
    from siem_triage_env.models import SIEMTriageEnvAction, ActionType
except ImportError:
    from client import SIEMTriageEnv
    from models import SIEMTriageEnvAction, ActionType


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

load_dotenv()
API_BASE_URL = os.environ.get("API_BASE_URL", "https://router.huggingface.co/v1")
MODEL_NAME = os.environ.get("MODEL_NAME", "meta-llama/Llama-3.1-8B-Instruct")
HF_TOKEN = os.environ.get("HF_TOKEN")
DEFAULT_ENV_URL = "ws://localhost:8000"


# ---------------------------------------------------------------------------
# System prompts (task-mode-aware)
# ---------------------------------------------------------------------------

SYSTEM_PROMPT_EASY = """You are a SOC analyst triaging security alerts.

You will receive a SIEM alert. Your job: decide if it is a real threat (true_positive) or a false alarm (false_positive).

## RULES — FOLLOW EXACTLY
1. You have only 5 steps total. Do NOT waste steps.
2. You may ONLY use these actions:
   - {"action_type": "investigate_alert"}
   - {"action_type": "classify", "classification": "true_positive"}
   - {"action_type": "classify", "classification": "false_positive"}
   - {"action_type": "submit"}

3. Follow this exact sequence:
   Step 1: {"action_type": "investigate_alert"}
   Step 2: {"action_type": "classify", "classification": "<your_decision>"}
   Step 3: {"action_type": "submit"}

## How to Decide
- External IP (203.x, 198.x) + attack patterns (SYN scan, failed logins, flood) → true_positive
- Internal IP (10.x, 192.168.x) + mentions Nessus/scheduled/authorized → false_positive
- FAILED_LOGINS > 200 from external IP → true_positive
- FAILED_LOGINS < 10 + password reset/helpdesk → false_positive
- DDoS with high PPS from external IP → true_positive
- High traffic from internal batch job → false_positive
- Ransomware/EDR alerts with file encryption → true_positive
- VPN certificate expired + auto-reconnect → false_positive
- Software update beaconing (Windows Update, Chrome) → false_positive

Respond with ONLY a JSON object. Nothing else."""


SYSTEM_PROMPT_MEDIUM = """You are a SOC analyst triaging security alerts.

You receive SIEM alerts and must investigate, classify, and assign severity.

## RULES
1. You have 10 steps.
2. Available actions:
   - {"action_type": "investigate_alert"}
   - {"action_type": "query_logs"}
   - {"action_type": "check_asset"}
   - {"action_type": "check_threat_intel"}
   - {"action_type": "classify", "classification": "true_positive"} or "false_positive"
   - {"action_type": "assign_severity", "severity": "critical"} — options: critical/high/medium/low
   - {"action_type": "submit"}

3. Recommended sequence:
   Step 1: investigate_alert → Step 2: query_logs → Step 3: check_asset
   Step 4: check_threat_intel → Step 5: classify → Step 6: assign_severity → Step 7: submit

## Severity Guide
- DDoS, active C2, ransomware, data exfiltration → critical
- Brute force from external, SQL injection, privilege escalation, phishing → high
- Port scan, reconnaissance → medium
- False positives → low

Respond with ONLY a JSON object. Nothing else."""


SYSTEM_PROMPT_HARD = """You are a SOC analyst performing full alert triage.

## RULES
1. You have 20 steps.
2. Available actions:
   - {"action_type": "investigate_alert"}
   - {"action_type": "query_logs"}
   - {"action_type": "check_asset"}
   - {"action_type": "check_threat_intel"}
   - {"action_type": "correlate_events"}
   - {"action_type": "classify", "classification": "true_positive"} or "false_positive"
   - {"action_type": "assign_severity", "severity": "critical"} — options: critical/high/medium/low
   - {"action_type": "identify_technique", "technique_id": "T1046"} — MITRE ATT&CK ID
   - {"action_type": "write_report", "report_text": "..."}
   - {"action_type": "submit"}

3. MITRE ATT&CK Quick Reference:
   T1046=Port Scan, T1110=Brute Force, T1498=DDoS, T1071=C2/Botnet,
   T1190=Web Attack, T1595=Recon, T1486=Ransomware, T1048=Data Exfil,
   T1068=Privilege Escalation, T1566=Phishing

Respond with ONLY a JSON object. Nothing else."""


def get_system_prompt(task_mode: str) -> str:
    if task_mode == "medium":
        return SYSTEM_PROMPT_MEDIUM
    elif task_mode == "hard":
        return SYSTEM_PROMPT_HARD
    return SYSTEM_PROMPT_EASY


# ---------------------------------------------------------------------------
# LLM client
# ---------------------------------------------------------------------------

def create_llm_client() -> OpenAI:
    if not HF_TOKEN:
        print("WARNING: HF_TOKEN not set.")
    return OpenAI(base_url=API_BASE_URL, api_key=HF_TOKEN or "dummy")


def ask_llm(client: OpenAI, conversation: list[dict]) -> str:
    try:
        response = client.chat.completions.create(
            model=MODEL_NAME,
            messages=conversation,
            max_tokens=256,
            temperature=0.3,
        )
        return response.choices[0].message.content.strip()
    except Exception as e:
        print(f"  LLM API error: {e}")
        return '{"action_type": "investigate_alert"}'


# ---------------------------------------------------------------------------
# Action parsing
# ---------------------------------------------------------------------------

def parse_action(text: str, legal_actions: list[str]) -> dict:
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict) and parsed.get("action_type") in legal_actions:
            return parsed
    except json.JSONDecodeError:
        pass

    json_match = re.search(r'\{[^}]+\}', text)
    if json_match:
        try:
            parsed = json.loads(json_match.group())
            if isinstance(parsed, dict) and parsed.get("action_type") in legal_actions:
                return parsed
        except json.JSONDecodeError:
            pass

    text_lower = text.lower()
    keyword_map = [
        ("investigate", "investigate_alert"),
        ("query_logs", "query_logs"), ("query logs", "query_logs"),
        ("check_asset", "check_asset"), ("check asset", "check_asset"),
        ("check_threat", "check_threat_intel"), ("threat_intel", "check_threat_intel"),
        ("correlate", "correlate_events"),
        ("true_positive", "classify"), ("false_positive", "classify"),
        ("assign_severity", "assign_severity"),
        ("identify_technique", "identify_technique"),
        ("write_report", "write_report"),
        ("submit", "submit"), ("skip", "skip"),
    ]

    for keyword, action_type in keyword_map:
        if keyword in text_lower and action_type in legal_actions:
            result = {"action_type": action_type}
            if action_type == "classify":
                result["classification"] = "false_positive" if "false_positive" in text_lower else "true_positive"
            elif action_type == "assign_severity":
                for sev in ["critical", "high", "medium", "low"]:
                    if sev in text_lower:
                        result["severity"] = sev
                        break
                else:
                    result["severity"] = "medium"
            elif action_type == "identify_technique":
                tech_match = re.search(r'T\d{4}', text)
                if tech_match:
                    result["technique_id"] = tech_match.group()
            elif action_type == "write_report":
                result["report_text"] = text[:200]
            return result

    if "investigate_alert" in legal_actions:
        return {"action_type": "investigate_alert"}
    return {"action_type": legal_actions[0]}


# ---------------------------------------------------------------------------
# Observation → prompt
# ---------------------------------------------------------------------------

def observation_to_prompt(obs) -> str:
    parts = [
        f"ALERT: {obs.alert_type} | ID: {obs.alert_id}",
        f"Source: {obs.source_ip} → Dest: {obs.destination_ip}",
        f"Severity hint: {obs.severity_hint}",
        f"Raw log: {obs.raw_log}",
    ]

    if obs.related_logs:
        parts.append("\nRELATED LOGS:")
        for log in obs.related_logs:
            parts.append(f"  {log}")

    if obs.asset_info:
        parts.append("\nASSET INFO:")
        for k, v in obs.asset_info.items():
            parts.append(f"  {k}: {v}")

    if obs.threat_intel:
        parts.append("\nTHREAT INTEL:")
        for k, v in obs.threat_intel.items():
            parts.append(f"  {k}: {v}")

    if obs.correlated_events:
        parts.append("\nCORRELATED EVENTS:")
        for event in obs.correlated_events:
            parts.append(f"  {event}")

    parts.append(f"\nStep {obs.step_count}/{obs.step_count + obs.steps_remaining} | {obs.steps_remaining} remaining")
    parts.append(f"Feedback: {obs.feedback}")
    parts.append(f"\n*** ONLY USE THESE ACTIONS: {', '.join(obs.legal_actions)} ***")
    parts.append("Respond with ONE JSON action:")

    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Run a single episode — with ground truth comparison
# ---------------------------------------------------------------------------

def run_episode(env_url: str, task_mode: str, llm_client: OpenAI, episode_num: int) -> dict:
    env = SIEMTriageEnv(base_url=env_url).sync()
    rewards: list[float] = []
    actions_taken: list[str] = []
    agent_classification = None
    agent_severity = None
    agent_technique = None

    with env:
        result = env.reset(task_mode=task_mode)
        obs = result.observation

        # Capture alert info for display
        alert_type = obs.alert_type
        alert_id = obs.alert_id
        source_ip = obs.source_ip
        dest_ip = obs.destination_ip

        # Get ground truth from state
        try:
            state = env.state()
            gt_classification = state.ground_truth_classification
            gt_severity = state.ground_truth_severity
            gt_technique = state.ground_truth_technique
        except Exception:
            gt_classification = "unknown"
            gt_severity = "unknown"
            gt_technique = "unknown"

        print(f"\n[START] Episode {episode_num} | task={task_mode} | model={MODEL_NAME}")
        print(f"  📋 Alert: {alert_type} | ID: {alert_id}")
        print(f"  🌐 {source_ip} → {dest_ip}")
        print(f"  ⚠️  Severity hint: {obs.severity_hint}")
        print(f"  {'─' * 50}")

        conversation = [
            {"role": "system", "content": get_system_prompt(task_mode)},
            {"role": "user", "content": observation_to_prompt(obs)},
        ]

        step_num = 0
        done = False

        while not done:
            step_num += 1

            llm_response = ask_llm(llm_client, conversation)
            action_dict = parse_action(llm_response, obs.legal_actions)
            action_type_str = action_dict.get("action_type", "investigate_alert")
            actions_taken.append(action_type_str)

            # Track agent decisions
            if action_type_str == "classify":
                agent_classification = action_dict.get("classification")
            if action_type_str == "assign_severity":
                agent_severity = action_dict.get("severity")
            if action_type_str == "identify_technique":
                agent_technique = action_dict.get("technique_id")

            action = SIEMTriageEnvAction(
                action_type=action_type_str,
                classification=action_dict.get("classification"),
                severity=action_dict.get("severity"),
                technique_id=action_dict.get("technique_id"),
                report_text=action_dict.get("report_text"),
                query=action_dict.get("query"),
            )

            try:
                result = env.step(action)
                obs = result.observation
                reward = result.reward
                done = result.done
            except Exception as e:
                print(f"  ❌ Step {step_num}: ERROR — {e}")
                break

            rewards.append(reward)

            # Pretty-print each step
            icon = {
                "investigate_alert": "🔍",
                "query_logs": "📋",
                "check_asset": "🖥️",
                "check_threat_intel": "🌐",
                "correlate_events": "🔗",
                "classify": "⚖️",
                "assign_severity": "🎯",
                "identify_technique": "🏷️",
                "write_report": "📝",
                "submit": "✅",
                "skip": "⏭️",
            }.get(action_type_str, "▶️")

            detail = ""
            if action_dict.get("classification"):
                detail = f" → {action_dict['classification']}"
            elif action_dict.get("severity"):
                detail = f" → {action_dict['severity']}"
            elif action_dict.get("technique_id"):
                detail = f" → {action_dict['technique_id']}"

            reward_str = f" [reward: {reward:.2f}]" if reward != 0 else ""
            print(f"  {icon} Step {step_num}: {action_type_str}{detail}{reward_str}")

            # Show revealed info
            if action_type_str == "query_logs" and obs.related_logs:
                for log in obs.related_logs[:2]:
                    print(f"       ↳ {log[:80]}")
            elif action_type_str == "check_asset" and obs.asset_info:
                print(f"       ↳ {obs.asset_info.get('hostname', '?')} | {obs.asset_info.get('role', '?')} | criticality: {obs.asset_info.get('criticality', '?')}")
            elif action_type_str == "check_threat_intel" and obs.threat_intel:
                print(f"       ↳ reputation: {obs.threat_intel.get('ip_reputation', '?')} | abuse_confidence: {obs.threat_intel.get('abuse_confidence', '?')} | country: {obs.threat_intel.get('country', '?')}")

            conversation.append({"role": "assistant", "content": llm_response})
            if not done:
                conversation.append({"role": "user", "content": observation_to_prompt(obs)})

            if step_num >= 25:
                break

        # --- Results comparison ---
        total_score = rewards[-1] if rewards else 0.0
        success = total_score > 0.5

        print(f"  {'─' * 50}")
        print(f"  📊 RESULT COMPARISON:")
        print(f"  {'─' * 50}")

        # Classification comparison
        class_match = agent_classification == gt_classification
        class_icon = "✅" if class_match else "❌"
        print(f"  {class_icon} Classification:  Agent={agent_classification or 'none':<16} Truth={gt_classification:<16} {'CORRECT' if class_match else 'WRONG'}")

        # Severity comparison (medium/hard only)
        if task_mode in ("medium", "hard") and gt_severity != "unknown":
            sev_match = agent_severity == gt_severity
            sev_icon = "✅" if sev_match else ("⚠️" if agent_severity else "❌")
            print(f"  {sev_icon} Severity:        Agent={agent_severity or 'none':<16} Truth={gt_severity:<16} {'CORRECT' if sev_match else 'WRONG'}")

        # Technique comparison (hard only)
        if task_mode == "hard" and gt_technique:
            tech_match = agent_technique == gt_technique
            tech_icon = "✅" if tech_match else "❌"
            print(f"  {tech_icon} MITRE Technique: Agent={agent_technique or 'none':<16} Truth={gt_technique:<16} {'CORRECT' if tech_match else 'WRONG'}")

        # Investigation path
        investigation_actions = [a for a in actions_taken if a in ("investigate_alert", "query_logs", "check_asset", "check_threat_intel", "correlate_events")]
        print(f"  🔍 Investigation:  {' → '.join(investigation_actions) if investigation_actions else 'NONE (no investigation!)'}")

        # Score
        score_icon = "🟢" if total_score >= 0.7 else ("🟡" if total_score >= 0.4 else "🔴")
        print(f"  {score_icon} Final Score:     {total_score:.3f}")
        print(f"  📝 Steps used:     {step_num}")

        print(f"\n[END] success={str(success).lower()} steps={step_num} score={total_score:.3f}")

    return {
        "episode": episode_num,
        "task_mode": task_mode,
        "alert_type": alert_type,
        "alert_id": alert_id,
        "steps": step_num,
        "total_reward": total_score,
        "rewards": rewards,
        "success": success,
        "agent_classification": agent_classification,
        "gt_classification": gt_classification,
        "class_correct": agent_classification == gt_classification,
        "agent_severity": agent_severity,
        "gt_severity": gt_severity,
        "sev_correct": agent_severity == gt_severity,
        "agent_technique": agent_technique,
        "gt_technique": gt_technique,
        "tech_correct": agent_technique == gt_technique if gt_technique else None,
        "investigation_actions": investigation_actions,
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="SIEMTriageEnv — LLM Inference Agent")
    parser.add_argument("--env-url", default=DEFAULT_ENV_URL)
    parser.add_argument("--task-mode", default="easy", choices=["easy", "medium", "hard"])
    parser.add_argument("--episodes", type=int, default=5)
    args = parser.parse_args()

    print("=" * 60)
    print("  🛡️  SIEMTriageEnv — LLM Inference Agent")
    print("=" * 60)
    print(f"  Environment: {args.env_url}")
    print(f"  Model:       {MODEL_NAME}")
    print(f"  API:         {API_BASE_URL}")
    print(f"  Task mode:   {args.task_mode}")
    print(f"  Episodes:    {args.episodes}")
    print("=" * 60)

    llm_client = create_llm_client()

    all_results = []
    for i in range(1, args.episodes + 1):
        result = run_episode(args.env_url, args.task_mode, llm_client, i)
        all_results.append(result)

    # =====================================================================
    # DETAILED SUMMARY
    # =====================================================================
    print(f"\n{'=' * 60}")
    print(f"  📊 DETAILED RESULTS — {args.episodes} Episodes ({args.task_mode} mode)")
    print(f"{'=' * 60}")

    # Per-episode table
    print(f"\n  {'Ep':>3} {'Alert Type':<20} {'Agent Decision':<16} {'Ground Truth':<16} {'Match':>5} {'Score':>6}")
    print(f"  {'─'*3} {'─'*20} {'─'*16} {'─'*16} {'─'*5} {'─'*6}")

    for r in all_results:
        match_icon = "✅" if r["class_correct"] else "❌"
        print(f"  {r['episode']:>3} {r['alert_type']:<20} {r['agent_classification'] or 'none':<16} {r['gt_classification']:<16} {match_icon:>5} {r['total_reward']:>6.3f}")

    # Accuracy metrics
    total = len(all_results)
    class_correct = sum(1 for r in all_results if r["class_correct"])
    class_accuracy = class_correct / total * 100

    print(f"\n  {'─' * 60}")
    print(f"  CLASSIFICATION ACCURACY")
    print(f"  {'─' * 60}")
    print(f"  Correct: {class_correct}/{total} ({class_accuracy:.0f}%)")

    # True positive detection rate
    tp_alerts = [r for r in all_results if r["gt_classification"] == "true_positive"]
    tp_detected = sum(1 for r in tp_alerts if r["class_correct"])
    if tp_alerts:
        print(f"  True Positive Detection Rate:  {tp_detected}/{len(tp_alerts)} ({tp_detected/len(tp_alerts)*100:.0f}%)")

    # False positive detection rate
    fp_alerts = [r for r in all_results if r["gt_classification"] == "false_positive"]
    fp_detected = sum(1 for r in fp_alerts if r["class_correct"])
    if fp_alerts:
        print(f"  False Positive Detection Rate: {fp_detected}/{len(fp_alerts)} ({fp_detected/len(fp_alerts)*100:.0f}%)")

    # Severity accuracy (medium/hard)
    if args.task_mode in ("medium", "hard"):
        sev_results = [r for r in all_results if r["agent_severity"] is not None]
        sev_correct = sum(1 for r in sev_results if r["sev_correct"])
        if sev_results:
            print(f"\n  SEVERITY ACCURACY")
            print(f"  Correct: {sev_correct}/{len(sev_results)} ({sev_correct/len(sev_results)*100:.0f}%)")

    # Technique accuracy (hard)
    if args.task_mode == "hard":
        tech_results = [r for r in all_results if r["tech_correct"] is not None]
        tech_correct = sum(1 for r in tech_results if r["tech_correct"])
        if tech_results:
            print(f"\n  MITRE ATT&CK TECHNIQUE ACCURACY")
            print(f"  Correct: {tech_correct}/{len(tech_results)} ({tech_correct/len(tech_results)*100:.0f}%)")

    # Overall stats
    total_rewards = [r["total_reward"] for r in all_results]
    successes = sum(1 for r in all_results if r["success"])
    avg_reward = sum(total_rewards) / len(total_rewards)

    print(f"\n  {'─' * 60}")
    print(f"  OVERALL METRICS")
    print(f"  {'─' * 60}")
    print(f"  Average reward:    {avg_reward:.3f}")
    print(f"  Success rate:      {successes}/{total} ({successes/total*100:.0f}%)")
    print(f"  Best score:        {max(total_rewards):.3f}")
    print(f"  Worst score:       {min(total_rewards):.3f}")

    # Misclassified alerts
    wrong = [r for r in all_results if not r["class_correct"]]
    if wrong:
        print(f"\n  ⚠️  MISCLASSIFIED ALERTS:")
        for r in wrong:
            print(f"    Episode {r['episode']}: {r['alert_type']} — Agent said {r['agent_classification']}, truth was {r['gt_classification']}")

    print(f"\n{'=' * 60}")


if __name__ == "__main__":
    main()