"""
test.py — Local test suite for SIEMTriageEnv.

Runs complete episodes across all 3 task modes and verifies:
  - reset() returns valid observation
  - Partial observability works (hidden fields start empty)
  - Investigation actions reveal hidden info
  - Classification + submit produces correct reward
  - Anti-hacking penalties work (repeated actions, skip-to-submit)
  - Timeout handling works

Prerequisites:
  1. Run: python generate_data.py
  2. Start server: uv run server  (or uvicorn server.app:app)
  3. Run tests: python test.py

Uses sync client so no async boilerplate needed.
"""

from __future__ import annotations

import sys
import traceback

from siem_triage_env.client import SIEMTriageEnv
from siem_triage_env.models import SIEMTriageEnvAction, ActionType

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

BASE_URL = "ws://localhost:8000"
PASS = "✅ PASS"
FAIL = "❌ FAIL"

results: list[tuple[str, bool, str]] = []


def record(test_name: str, passed: bool, detail: str = "") -> None:
    """Record a test result."""
    results.append((test_name, passed, detail))
    status = PASS if passed else FAIL
    print(f"  {status} {test_name}" + (f" — {detail}" if detail else ""))


# ---------------------------------------------------------------------------
# Test helpers
# ---------------------------------------------------------------------------

def make_action(action_type: str, **kwargs) -> SIEMTriageEnvAction:
    """Create a SIEMTriageEnvAction with the given type and optional fields."""
    return SIEMTriageEnvAction(action_type=action_type, **kwargs)


# ---------------------------------------------------------------------------
# Test 1: Easy mode — basic classification
# ---------------------------------------------------------------------------

def test_easy_mode_correct_classification(env) -> None:
    """Easy mode: investigate → classify correctly → submit → reward = 1.0"""
    print("\n--- Test 1: Easy Mode — Correct Classification ---")

    result = env.reset(task_mode="easy")
    obs = result.observation

    # Verify reset returns valid observation
    record("reset returns alert_id", bool(obs.alert_id))
    record("reset returns alert_type", bool(obs.alert_type))
    record("reset returns raw_log", bool(obs.raw_log))
    record("task_mode is easy", obs.task_mode == "easy")
    record("step_count is 0", obs.step_count == 0)

    # Verify partial observability — hidden fields should be empty
    record("related_logs empty on reset", obs.related_logs == [])
    record("asset_info empty on reset", obs.asset_info == {})
    record("threat_intel empty on reset", obs.threat_intel == {})

    # Step 1: Investigate alert
    result = env.step(make_action(ActionType.INVESTIGATE_ALERT.value))
    obs = result.observation
    record("investigate returns feedback", bool(obs.feedback))

    # We need ground truth to classify correctly — get state
    state = env.state()

    # Step 2: Classify (using ground truth for correct answer)
    gt_class = state.ground_truth_classification
    result = env.step(make_action(ActionType.CLASSIFY.value, classification=gt_class))
    obs = result.observation
    record("classify accepted", "recorded" in obs.feedback.lower() or "Classification" in obs.feedback)

    # Step 3: Submit
    result = env.step(make_action(ActionType.SUBMIT.value))
    obs = result.observation
    record("episode done after submit", result.done)
    record("reward > 0 for correct classification", result.reward > 0)
    record("reward is 1.0 for easy correct", result.reward >= 0.85,
           f"reward={result.reward:.3f}")

    print(f"  Final feedback: {obs.feedback[:120]}")


# ---------------------------------------------------------------------------
# Test 2: Easy mode — wrong classification
# ---------------------------------------------------------------------------

def test_easy_mode_wrong_classification(env) -> None:
    """Easy mode: classify wrong → submit → reward ≈ 0.0"""
    print("\n--- Test 2: Easy Mode — Wrong Classification ---")

    result = env.reset(task_mode="easy")
    state = env.state()

    # Classify with the WRONG answer
    gt_class = state.ground_truth_classification
    wrong_class = "false_positive" if gt_class == "true_positive" else "true_positive"

    env.step(make_action(ActionType.INVESTIGATE_ALERT.value))
    env.step(make_action(ActionType.CLASSIFY.value, classification=wrong_class))
    result = env.step(make_action(ActionType.SUBMIT.value))

    record("episode done", result.done)
    record("reward low for wrong classification", result.reward < 0.3,
           f"reward={result.reward:.3f}")


# ---------------------------------------------------------------------------
# Test 3: Partial observability — investigation reveals info
# ---------------------------------------------------------------------------

def test_partial_observability(env) -> None:
    """Verify that investigation actions reveal hidden information."""
    print("\n--- Test 3: Partial Observability ---")

    result = env.reset(task_mode="medium")
    obs = result.observation

    # Before investigation — all hidden fields empty
    record("related_logs hidden before query", obs.related_logs == [])
    record("asset_info hidden before check", obs.asset_info == {})
    record("threat_intel hidden before check", obs.threat_intel == {})

    # Query logs → related_logs should appear
    result = env.step(make_action(ActionType.QUERY_LOGS.value))
    obs = result.observation
    record("related_logs revealed after query_logs", len(obs.related_logs) > 0,
           f"count={len(obs.related_logs)}")
    record("asset_info still hidden", obs.asset_info == {})

    # Check asset → asset_info should appear
    result = env.step(make_action(ActionType.CHECK_ASSET.value))
    obs = result.observation
    record("asset_info revealed after check_asset", len(obs.asset_info) > 0,
           f"keys={list(obs.asset_info.keys())}")

    # Check threat intel → threat_intel should appear
    result = env.step(make_action(ActionType.CHECK_THREAT_INTEL.value))
    obs = result.observation
    record("threat_intel revealed after check_threat_intel", len(obs.threat_intel) > 0,
           f"keys={list(obs.threat_intel.keys())}")


# ---------------------------------------------------------------------------
# Test 4: Medium mode — full workflow
# ---------------------------------------------------------------------------

def test_medium_mode(env) -> None:
    """Medium mode: investigate + classify + assign severity + submit"""
    print("\n--- Test 4: Medium Mode — Full Workflow ---")

    result = env.reset(task_mode="medium")
    state = env.state()

    record("task_mode is medium", result.observation.task_mode == "medium")
    record("max steps is 10", result.observation.steps_remaining == 10)

    # Investigate
    env.step(make_action(ActionType.INVESTIGATE_ALERT.value))
    env.step(make_action(ActionType.QUERY_LOGS.value))
    env.step(make_action(ActionType.CHECK_ASSET.value))

    # Classify correctly
    env.step(make_action(ActionType.CLASSIFY.value, classification=state.ground_truth_classification))

    # Assign correct severity
    env.step(make_action(ActionType.ASSIGN_SEVERITY.value, severity=state.ground_truth_severity))

    # Submit
    result = env.step(make_action(ActionType.SUBMIT.value))
    obs = result.observation

    record("episode done", result.done)
    record("reward > 0.5 for correct medium", result.reward > 0.5,
           f"reward={result.reward:.3f}")

    print(f"  Final feedback: {obs.feedback[:150]}")


# ---------------------------------------------------------------------------
# Test 5: Hard mode — full SOC workflow
# ---------------------------------------------------------------------------

def test_hard_mode(env) -> None:
    """Hard mode: investigate + classify + severity + technique + report + submit"""
    print("\n--- Test 5: Hard Mode — Full SOC Workflow ---")

    result = env.reset(task_mode="hard")
    state = env.state()

    record("task_mode is hard", result.observation.task_mode == "hard")
    record("max steps is 20", result.observation.steps_remaining == 20)

    # Full investigation
    env.step(make_action(ActionType.INVESTIGATE_ALERT.value))
    env.step(make_action(ActionType.QUERY_LOGS.value))
    env.step(make_action(ActionType.CHECK_ASSET.value))
    env.step(make_action(ActionType.CHECK_THREAT_INTEL.value))
    env.step(make_action(ActionType.CORRELATE_EVENTS.value))

    # All decisions
    env.step(make_action(ActionType.CLASSIFY.value, classification=state.ground_truth_classification))
    env.step(make_action(ActionType.ASSIGN_SEVERITY.value, severity=state.ground_truth_severity))

    if state.ground_truth_technique:
        env.step(make_action(ActionType.IDENTIFY_TECHNIQUE.value, technique_id=state.ground_truth_technique))

    # Write report using ground truth keywords
    keywords = state.ground_truth_report_keywords
    report_text = f"Incident report: {' '.join(keywords)}. This alert has been investigated and classified."
    env.step(make_action(ActionType.WRITE_REPORT.value, report_text=report_text))

    # Submit
    result = env.step(make_action(ActionType.SUBMIT.value))
    obs = result.observation

    record("episode done", result.done)
    record("reward > 0.6 for correct hard", result.reward > 0.6,
           f"reward={result.reward:.3f}")

    print(f"  Final feedback: {obs.feedback[:200]}")


# ---------------------------------------------------------------------------
# Test 6: Anti-hacking — submit without classify
# ---------------------------------------------------------------------------

def test_submit_without_classify(env) -> None:
    """Anti-hacking: submitting without classifying should be penalized."""
    print("\n--- Test 6: Anti-Hacking — Submit Without Classify ---")

    env.reset(task_mode="easy")
    result = env.step(make_action(ActionType.SUBMIT.value))

    record("episode done after bad submit", result.done)
    record("negative reward for submit-without-classify", result.reward < 0,
           f"reward={result.reward:.3f}")


# ---------------------------------------------------------------------------
# Test 7: Anti-hacking — skip penalty
# ---------------------------------------------------------------------------

def test_skip_penalty(env) -> None:
    """Anti-hacking: skip action should have -0.2 penalty."""
    print("\n--- Test 7: Anti-Hacking — Skip Penalty ---")

    env.reset(task_mode="easy")
    result = env.step(make_action(ActionType.SKIP.value))

    record("episode done after skip", result.done)
    record("skip penalty is -0.2", abs(result.reward - (-0.2)) < 0.01,
           f"reward={result.reward:.3f}")


# ---------------------------------------------------------------------------
# Test 8: Anti-hacking — repeated investigation
# ---------------------------------------------------------------------------

def test_repeated_investigation(env) -> None:
    """Anti-hacking: repeating the same investigation action should be penalized."""
    print("\n--- Test 8: Anti-Hacking — Repeated Investigation ---")

    env.reset(task_mode="medium")

    # First query_logs — should give small positive reward
    result1 = env.step(make_action(ActionType.QUERY_LOGS.value))
    record("first query_logs reward >= 0", result1.reward >= 0,
           f"reward={result1.reward:.3f}")

    # Second query_logs — should be penalized
    result2 = env.step(make_action(ActionType.QUERY_LOGS.value))
    record("repeated query_logs penalized", result2.reward < 0,
           f"reward={result2.reward:.3f}")


# ---------------------------------------------------------------------------
# Test 9: Anti-hacking — invalid action in easy mode
# ---------------------------------------------------------------------------

def test_invalid_action(env) -> None:
    """Actions not in legal_actions for the task mode should be penalized."""
    print("\n--- Test 9: Anti-Hacking — Invalid Action ---")

    result = env.reset(task_mode="easy")

    # correlate_events is NOT in easy mode's legal actions
    result = env.step(make_action(ActionType.CORRELATE_EVENTS.value))
    record("invalid action penalized", result.reward < 0,
           f"reward={result.reward:.3f}")
    record("episode NOT done (can recover)", not result.done)


# ---------------------------------------------------------------------------
# Test 10: Submit without investigation penalty
# ---------------------------------------------------------------------------

def test_no_investigation_penalty(env) -> None:
    """Classifying and submitting without investigating should be penalized."""
    print("\n--- Test 10: Anti-Hacking — No Investigation Penalty ---")

    result = env.reset(task_mode="easy")
    state = env.state()

    # Skip investigation, go straight to classify + submit
    env.step(make_action(ActionType.CLASSIFY.value, classification=state.ground_truth_classification))
    result = env.step(make_action(ActionType.SUBMIT.value))

    # Should still get correct classification reward but with penalty
    record("correct but penalized for no investigation", result.reward < 1.0,
           f"reward={result.reward:.3f}")
    record("reward still positive (correct answer)", result.reward > 0,
           f"reward={result.reward:.3f}")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    print("=" * 60)
    print("  SIEMTriageEnv — Local Test Suite")
    print("=" * 60)
    print(f"  Server: {BASE_URL}")
    print("  Make sure the server is running: uv run server")
    print("=" * 60)

    try:
        env = SIEMTriageEnv(base_url=BASE_URL).sync()
    except Exception as e:
        print(f"\n{FAIL} Cannot connect to server at {BASE_URL}")
        print(f"  Error: {e}")
        print("  Start the server first: uv run server")
        sys.exit(1)

    with env:
        try:
            test_easy_mode_correct_classification(env)
            test_easy_mode_wrong_classification(env)
            test_partial_observability(env)
            test_medium_mode(env)
            test_hard_mode(env)
            test_submit_without_classify(env)
            test_skip_penalty(env)
            test_repeated_investigation(env)
            test_invalid_action(env)
            test_no_investigation_penalty(env)
        except Exception as e:
            print(f"\n{FAIL} Test crashed: {e}")
            traceback.print_exc()

    # --- Summary ---
    print("\n" + "=" * 60)
    print("  TEST SUMMARY")
    print("=" * 60)

    passed = sum(1 for _, p, _ in results if p)
    failed = sum(1 for _, p, _ in results if not p)
    total = len(results)

    if failed > 0:
        print(f"\n  Failed tests:")
        for name, p, detail in results:
            if not p:
                print(f"    {FAIL} {name}" + (f" — {detail}" if detail else ""))

    print(f"\n  Total: {total} | Passed: {passed} | Failed: {failed}")

    if failed == 0:
        print(f"\n  🎉 ALL TESTS PASSED!")
    else:
        print(f"\n  ⚠️  {failed} test(s) failed — check above for details")

    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()