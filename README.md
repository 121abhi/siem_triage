---
title: SIEM Triage Env
emoji: 🛡️
colorFrom: red
colorTo: yellow
sdk: docker
app_port: 7860
pinned: false
tags:
  - openenv
---

# 🛡️ SIEMTriageEnv — SOC Alert Triage RL Environment

An OpenEnv reinforcement learning environment that trains LLM agents to triage security alerts like expert SOC (Security Operations Center) analysts.

## Problem

SOC analysts investigate thousands of security alerts daily. 95% are false positives, leading to massive alert fatigue and wasted resources. SIEMTriageEnv trains RL agents to classify, investigate, and respond to alerts accurately and efficiently.

## Key Innovation: Partial Observability

Unlike simple classification tasks, this environment uses **partial observability** — the agent doesn't see all information upfront. It must actively choose investigation actions to reveal hidden context before making a triage decision.

- **Alert header** → always visible
- **Related logs** → revealed after `query_logs`
- **Asset info** → revealed after `check_asset`
- **Threat intel** → revealed after `check_threat_intel`

## 3 Task Modes

| Mode | Steps | Actions | Reward |
|------|-------|---------|--------|
| Easy | 5 | Investigate → Classify → Submit | Binary (correct/wrong) |
| Medium | 10 | + Query logs, Check asset, Threat intel, Assign severity | Multi-component |
| Hard | 20 | + MITRE ATT&CK technique, Write report, Correlate events | Full SOC workflow |

## Usage

```python
from siem_triage_env import SIEMTriageEnv, SIEMTriageEnvAction

env = SIEMTriageEnv(base_url="https://YOUR-SPACE.hf.space").sync()
with env:
    result = env.reset(task_mode="easy")
    result = env.step(SIEMTriageEnvAction(action_type="investigate_alert"))
    result = env.step(SIEMTriageEnvAction(action_type="classify", classification="true_positive"))
    result = env.step(SIEMTriageEnvAction(action_type="submit"))
    print(f"Reward: {result.reward}")
```

## Data Sources

- **CICIDS2017** — Canadian Institute for Cybersecurity labeled network flow data
- **MITRE ATT&CK** — Technique classification framework
- Synthetic alerts generated from real attack patterns

## Theme

Theme 3.1 — World Modeling: Professional Tasks

## Reward Curve
![Reward Curve](./assets/reward_curve.png)
The top chart has bars for per-step rewards plus a rolling average trend line in green. The green dots highlight steps where the agent scored. The orange dashed line shows overall average.
The bottom chart shows cumulative success rate — what percentage of steps had non-zero reward over time. If this trends upward, the model is learning.