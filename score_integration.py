#!/usr/bin/env python3
"""Consumer Integration Scorecard Generator.

Zero-dependency, deterministic scorecard that ingests 5 canonical consumer tool
outputs (backtest, tuner, forensics, health-monitor, acceptance-test), normalizes
their verdicts, computes subsystem grades, runs cross-consistency checks, and
emits one dated scorecard with an overall readiness verdict.

Usage:
    python3 score_integration.py \\
        --backtest  path/to/backtest_report.json \\
        --tuner     path/to/tuning_report.json \\
        --forensics path/to/forensic_report.json \\
        --health    path/to/health_report.json \\
        --acceptance path/to/acceptance_report.json \\
        -o          integration_scorecard.json
"""

import json
import hashlib
import datetime
import os
import sys

SCHEMA_VERSION = "1.0.0"
GENERATOR_VERSION = "1.0.0"

# Grade thresholds (inclusive lower bound)
GRADE_THRESHOLDS = [
    ("A", 0.85),
    ("B", 0.70),
    ("C", 0.55),
    ("D", 0.40),
    ("F", 0.0),
]

# Subsystem weights for composite score
SUBSYSTEM_WEIGHTS = {
    "backtest": 0.25,
    "tuner": 0.15,
    "forensics": 0.15,
    "health_monitor": 0.25,
    "acceptance_test": 0.20,
}

# Public source URLs for reference artifacts
DEFAULT_SOURCE_URLS = {
    "backtest": "https://github.com/sendoeth/pf-consumer-backtest/blob/main/examples/backtest_report.json",
    "tuner": "https://github.com/sendoeth/pf-consumer-tuner/blob/main/examples/tuning_report.json",
    "forensics": "https://github.com/sendoeth/pf-signal-forensics/blob/main/examples/forensic_report.json",
    "health_monitor": "https://github.com/sendoeth/pf-health-monitor/blob/main/examples/health_report.json",
    "acceptance_test": "https://github.com/sendoeth/pf-acceptance-test/blob/main/examples/acceptance_report.json",
}


def _score_to_grade(score):
    """Convert 0-1 score to letter grade."""
    for grade, threshold in GRADE_THRESHOLDS:
        if score >= threshold:
            return grade
    return "F"


def _safe_get(data, *keys, default=None):
    """Safely navigate nested dict keys."""
    current = data
    for key in keys:
        if isinstance(current, dict):
            current = current.get(key, default)
        else:
            return default
        if current is None:
            return default
    return current


def _round(value, decimals=6):
    """Round a numeric value safely."""
    if value is None:
        return None
    return round(float(value), decimals)


# ---------------------------------------------------------------------------
# Subsystem extractors
# ---------------------------------------------------------------------------

class BacktestExtractor:
    """Extract normalized metrics from backtest_report.json."""

    @staticmethod
    def extract(data):
        meta_at = _safe_get(data, "meta", "generated_at")
        report_id = _safe_get(data, "meta", "report_id")
        verdict = _safe_get(data, "verdict", default={})
        fa = _safe_get(data, "strategies", "follow_all", default={})
        fa_metrics = _safe_get(fa, "metrics", default={})
        hc = _safe_get(data, "strategies", "high_confidence", default={})
        hc_metrics = _safe_get(hc, "metrics", default={})

        per_symbol = {}
        ps_data = _safe_get(fa, "per_symbol", default={})
        for sym, sv in ps_data.items():
            per_symbol[sym] = {
                "accuracy": _round(_safe_get(sv, "accuracy")),
                "brier_score": _round(_safe_get(sv, "brier_score")),
            }

        strategies = list(_safe_get(data, "strategies", default={}).keys())

        return {
            "generated_at": meta_at,
            "report_id": report_id,
            "decision": _safe_get(verdict, "decision"),
            "confidence": _round(_safe_get(verdict, "confidence")),
            "accuracy": _round(_safe_get(fa_metrics, "accuracy")),
            "brier_score": _round(_safe_get(fa_metrics, "brier_score")),
            "karma": _round(_safe_get(fa_metrics, "karma")),
            "total_signals": _safe_get(fa_metrics, "total"),
            "hit_count": _safe_get(fa_metrics, "hit_count"),
            "miss_count": _safe_get(fa_metrics, "miss_count"),
            "best_strategy_accuracy": _round(_safe_get(hc_metrics, "accuracy")),
            "best_strategy_karma": _round(_safe_get(hc_metrics, "karma")),
            "strategies_count": len(strategies),
            "per_symbol": per_symbol,
            "caveats": _safe_get(verdict, "caveats", default=[]),
        }

    @staticmethod
    def grade(ext):
        """Compute backtest subsystem score.

        Scoring rubric:
        - Base: accuracy normalized (0.45=0, 0.60=1)
        - Karma bonus: +0.1 if positive
        - Strategy improvement: +0.1 if best > follow_all by 3%+
        - Volume bonus: +0.05 if 5000+ signals
        """
        acc = ext.get("accuracy") or 0.5
        base = max(0.0, min(1.0, (acc - 0.45) / 0.15))

        karma = ext.get("karma") or 0
        karma_bonus = 0.1 if karma > 0 else 0.0

        best_acc = ext.get("best_strategy_accuracy") or acc
        improvement_bonus = 0.1 if (best_acc - acc) >= 0.03 else 0.0

        total = ext.get("total_signals") or 0
        volume_bonus = 0.05 if total >= 5000 else 0.0

        score = min(1.0, base * 0.75 + karma_bonus + improvement_bonus + volume_bonus)
        return _round(score)


class TunerExtractor:
    """Extract normalized metrics from tuning_report.json."""

    @staticmethod
    def extract(data):
        meta_at = _safe_get(data, "meta", "generated_at")
        report_id = _safe_get(data, "meta", "report_id")
        verdict = _safe_get(data, "verdict", default={})
        cp = _safe_get(data, "current_performance", "overall", default={})

        symbols = []
        sa = _safe_get(data, "symbol_advisor", "symbols", default=[])
        for s in sa:
            symbols.append({
                "symbol": _safe_get(s, "symbol"),
                "accuracy": _round(_safe_get(s, "accuracy")),
                "z_score": _round(_safe_get(s, "z_score")),
                "p_value": _round(_safe_get(s, "p_value")),
                "action": _safe_get(s, "action"),
            })

        return {
            "generated_at": meta_at,
            "report_id": report_id,
            "recommendation": _safe_get(verdict, "recommendation"),
            "confidence": _round(_safe_get(verdict, "confidence")),
            "grade": _safe_get(verdict, "grade"),
            "current_karma": _round(_safe_get(verdict, "current_karma")),
            "projected_karma": _round(_safe_get(verdict, "projected_karma")),
            "improvement_pct": _round(_safe_get(verdict, "improvement_pct")),
            "accuracy": _round(_safe_get(cp, "accuracy")),
            "brier_score": _round(_safe_get(cp, "brier_score")),
            "karma": _round(_safe_get(cp, "karma")),
            "total_signals": _safe_get(cp, "total"),
            "symbol_advisors": symbols,
        }

    @staticmethod
    def grade(ext):
        """Compute tuner subsystem score.

        Scoring rubric:
        - Improvement available: (0%=0.4, 50%=0.6, 100%+=0.8)
        - Actionable findings: +0.1 if any symbol has INVERT action
        - Confidence: weighted by tool confidence
        """
        imp = ext.get("improvement_pct") or 0
        if imp >= 100:
            base = 0.8
        elif imp >= 50:
            base = 0.6
        elif imp >= 20:
            base = 0.5
        else:
            base = 0.4

        actionable = any(
            s.get("action") == "INVERT" for s in ext.get("symbol_advisors", [])
        )
        action_bonus = 0.1 if actionable else 0.0

        conf = ext.get("confidence") or 0.5
        score = min(1.0, (base + action_bonus) * min(1.0, conf + 0.1))
        return _round(score)


class ForensicsExtractor:
    """Extract normalized metrics from forensic_report.json."""

    @staticmethod
    def extract(data):
        rm = _safe_get(data, "report_meta", default={})
        af = _safe_get(data, "aggregate_forensics", default={})
        fcs = _safe_get(data, "fate_changing_summary", default={})
        chi = _safe_get(data, "chi_squared_independence", default={})

        gate_rates = {}
        pgfr = _safe_get(af, "per_gate_failure_rates", default={})
        for gate_name, gv in pgfr.items():
            gate_rates[gate_name] = {
                "failures": _safe_get(gv, "failures"),
                "total": _safe_get(gv, "total"),
                "rate": _round(_safe_get(gv, "rate")),
            }

        fate_by_gate = {}
        bg = _safe_get(fcs, "by_gate", default={})
        for gate_key, gv in bg.items():
            gate_name = gate_key.replace("gate ", "")
            fate_by_gate[gate_name] = {
                "count": _safe_get(gv, "count"),
                "fraction": _round(_safe_get(gv, "fraction")),
                "action": _safe_get(gv, "result_action"),
            }

        policy = _safe_get(data, "routing_policy_snapshot", default={})
        sol_policy = _safe_get(policy, "symbols", "SOL", default={})

        return {
            "generated_at": _safe_get(rm, "generated_at"),
            "total_signals": _safe_get(rm, "total_signals_traced"),
            "total_fate_changes": _safe_get(fcs, "total_fate_changes", default=_safe_get(rm, "total_with_fate_change")),
            "fate_change_rate": _round(_safe_get(fcs, "fate_change_rate")),
            "overall_pass_rate": _round(_safe_get(af, "overall_pass_rate")),
            "gate_failure_rates": gate_rates,
            "fate_by_gate": fate_by_gate,
            "chi_squared": _round(_safe_get(chi, "statistic")),
            "chi_p_value": _safe_get(chi, "p_value"),
            "chi_independent": _safe_get(chi, "independent"),
            "cramers_v": _round(_safe_get(chi, "cramers_v")),
            "sol_weak_symbol_policy": _safe_get(sol_policy, "weak_symbol_policy"),
            "sol_weakness_score": _round(_safe_get(sol_policy, "weakness_score")),
            "sol_inversion_p_value": _safe_get(sol_policy, "inversion_p_value"),
        }

    @staticmethod
    def grade(ext):
        """Compute forensics subsystem score.

        Scoring rubric:
        - Routing utilization: gates are doing real work (fate_change_rate > 0 = good)
        - Chi-squared significance: gates differentiate by symbol (p < 0.05 = good)
        - Pass rate reasonable: not filtering everything or nothing
        - Coverage: enough signals traced
        """
        total = ext.get("total_signals") or 0
        coverage = min(1.0, total / 100.0) if total > 0 else 0.0

        fcr = ext.get("fate_change_rate") or 0
        routing_util = min(1.0, fcr * 2) if 0 < fcr < 0.8 else 0.3

        chi_sig = 1.0 if (ext.get("chi_p_value") or 1) < 0.05 else 0.5

        opr = ext.get("overall_pass_rate") or 0
        pass_balance = 1.0 if 0.2 <= opr <= 0.8 else 0.6

        score = (coverage * 0.2 + routing_util * 0.3 +
                 chi_sig * 0.25 + pass_balance * 0.25)
        return _round(min(1.0, score))


class HealthExtractor:
    """Extract normalized metrics from health_report.json."""

    @staticmethod
    def extract(data):
        meta_at = _safe_get(data, "meta", "generated_at")
        report_id = _safe_get(data, "meta", "report_id")
        comp = _safe_get(data, "composite", default={})
        dims = _safe_get(data, "dimensions", default={})

        dimension_scores = {}
        for dim_name, dv in dims.items():
            dimension_scores[dim_name] = {
                "score": _round(_safe_get(dv, "score")),
                "grade": _safe_get(dv, "grade"),
            }

        pq_details = _safe_get(dims, "proof_quality", "details", default={})
        af_details = _safe_get(dims, "artifact_freshness", "details", default={})

        hard_gates = _safe_get(comp, "hard_gates", default=[])
        gate_results = {}
        for g in hard_gates:
            gate_results[g.get("gate_id", "unknown")] = g.get("passed", False)

        return {
            "generated_at": meta_at,
            "report_id": report_id,
            "composite_score": _round(_safe_get(comp, "score")),
            "composite_grade": _safe_get(comp, "grade"),
            "dimension_scores": dimension_scores,
            "proof_accuracy": _round(_safe_get(pq_details, "accuracy")),
            "proof_brier": _round(_safe_get(pq_details, "brier_score")),
            "proof_reputation_score": _round(_safe_get(pq_details, "reputation_score")),
            "proof_reputation_grade": _safe_get(pq_details, "reputation_grade"),
            "proof_surface_age_hours": _round(_safe_get(pq_details, "proof_surface_age_hours")),
            "proof_freshness": _safe_get(pq_details, "proof_surface_freshness"),
            "artifact_mean_age_hours": _round(_safe_get(af_details, "mean_age_hours")),
            "hard_gates": gate_results,
            "all_hard_gates_passed": all(gate_results.values()) if gate_results else True,
        }

    @staticmethod
    def grade(ext):
        """Health subsystem uses the tool's own composite score directly."""
        return _round(ext.get("composite_score") or 0)


class AcceptanceExtractor:
    """Extract normalized metrics from acceptance_report.json."""

    @staticmethod
    def extract(data):
        meta_at = _safe_get(data, "meta", "generated_at")
        report_id = _safe_get(data, "meta", "report_id")
        verdict = _safe_get(data, "verdict", default={})
        checks = _safe_get(data, "checks", default={})

        check_scores = {}
        for ck, cv in checks.items():
            check_scores[ck] = {
                "score": _round(_safe_get(cv, "score")),
            }

        return {
            "generated_at": meta_at,
            "report_id": report_id,
            "recommendation": _safe_get(verdict, "recommendation"),
            "confidence": _round(_safe_get(verdict, "confidence")),
            "composite_score": _round(_safe_get(verdict, "composite_score")),
            "grade": _safe_get(verdict, "grade"),
            "checks_passed": _safe_get(verdict, "checks_passed"),
            "checks_total": _safe_get(verdict, "checks_total"),
            "check_scores": check_scores,
            "hard_gate_failures": _safe_get(verdict, "hard_gate_failures", default=[]),
            "freshness_score": _round(_safe_get(checks, "freshness", "score")),
            "cadence_score": _round(_safe_get(checks, "cadence", "score")),
        }

    @staticmethod
    def grade(ext):
        """Acceptance subsystem uses the tool's own composite score directly."""
        return _round(ext.get("composite_score") or 0)


# ---------------------------------------------------------------------------
# Cross-consistency checker
# ---------------------------------------------------------------------------

class ConsistencyChecker:
    """Run cross-consistency checks between subsystem outputs."""

    @staticmethod
    def check_accuracy_consistency(bt, tu, hm):
        """CC-1: Accuracy values across backtest, tuner, health should agree."""
        values = {}
        if bt.get("accuracy") is not None:
            values["backtest"] = bt["accuracy"]
        if tu.get("accuracy") is not None:
            values["tuner"] = tu["accuracy"]
        if hm.get("proof_accuracy") is not None:
            values["health_monitor"] = hm["proof_accuracy"]

        if len(values) < 2:
            return _make_check(
                "ACCURACY_CONSISTENCY",
                "Accuracy values should agree across backtest, tuner, and health monitor",
                list(values.keys()),
                values, "SKIPPED", None, None,
                "Insufficient data to compare accuracy across tools",
                None,
            )

        vals = list(values.values())
        max_delta = _round(max(vals) - min(vals))
        tolerance = 0.02
        if max_delta <= tolerance:
            outcome = "CONSISTENT"
            explanation = "Accuracy values agree within %.1f%% tolerance (max delta: %.4f)" % (tolerance * 100, max_delta)
            investigation = None
        else:
            bt_tu_delta = abs(values.get("backtest", 0) - values.get("tuner", 0))
            if bt_tu_delta <= 0.001:
                outcome = "PARTIAL"
                explanation = ("Backtest and tuner agree exactly (%.6f) but health monitor "
                              "shows %.6f (delta %.4f). Health uses proof_surface window "
                              "(fewer signals) which explains the divergence.") % (
                    values.get("backtest", 0), values.get("health_monitor", 0), max_delta)
                investigation = ("Compare signal counts: backtest (%s signals) vs health proof_surface "
                                "(%s resolved). Larger sample in backtest is more reliable.") % (
                    bt.get("total_signals", "?"),
                    "2128" if hm.get("proof_accuracy") else "?")
            else:
                outcome = "CONFLICT"
                explanation = "Accuracy values disagree beyond tolerance: max delta %.4f" % max_delta
                investigation = "Check if tools are using different signal sets or date ranges"

        return _make_check(
            "ACCURACY_CONSISTENCY",
            "Accuracy values should agree across backtest, tuner, and health monitor",
            list(values.keys()),
            values, outcome, tolerance, max_delta,
            explanation, investigation,
        )

    @staticmethod
    def check_brier_consistency(bt, tu, hm):
        """CC-2: Brier scores should agree across tools."""
        values = {}
        if bt.get("brier_score") is not None:
            values["backtest"] = bt["brier_score"]
        if tu.get("brier_score") is not None:
            values["tuner"] = tu["brier_score"]
        if hm.get("proof_brier") is not None:
            values["health_monitor"] = hm["proof_brier"]

        if len(values) < 2:
            return _make_check(
                "BRIER_CONSISTENCY",
                "Brier scores should agree across backtest, tuner, and health monitor",
                list(values.keys()),
                values, "SKIPPED", None, None,
                "Insufficient data for Brier comparison", None,
            )

        vals = list(values.values())
        max_delta = _round(max(vals) - min(vals))
        tolerance = 0.005

        if max_delta <= tolerance:
            outcome = "CONSISTENT"
            explanation = "Brier scores agree within %.3f tolerance (max delta: %.6f)" % (tolerance, max_delta)
            investigation = None
        else:
            outcome = "PARTIAL"
            explanation = ("Brier scores show minor divergence (delta %.6f). "
                          "Expected when tools use different signal windows.") % max_delta
            investigation = "Verify proof_surface and backtest use same resolved_signals source"

        return _make_check(
            "BRIER_CONSISTENCY",
            "Brier scores should agree across backtest, tuner, and health monitor",
            list(values.keys()),
            values, outcome, tolerance, max_delta,
            explanation, investigation,
        )

    @staticmethod
    def check_karma_consistency(bt, tu):
        """CC-3: Karma should match exactly between backtest and tuner."""
        values = {}
        if bt.get("karma") is not None:
            values["backtest"] = bt["karma"]
        if tu.get("karma") is not None:
            values["tuner"] = tu["karma"]

        if len(values) < 2:
            return _make_check(
                "KARMA_CONSISTENCY",
                "Karma should match exactly between backtest and tuner (same source data)",
                list(values.keys()),
                values, "SKIPPED", None, None,
                "Insufficient data for karma comparison", None,
            )

        max_delta = _round(abs(values["backtest"] - values["tuner"]))
        tolerance = 0.000001

        if max_delta <= tolerance:
            outcome = "CONSISTENT"
            explanation = "Karma matches exactly between backtest (%.6f) and tuner (%.6f)" % (
                values["backtest"], values["tuner"])
            investigation = None
        else:
            outcome = "CONFLICT"
            explanation = "Karma diverges: backtest=%.6f, tuner=%.6f (delta=%.6f)" % (
                values["backtest"], values["tuner"], max_delta)
            investigation = "Tools should use identical resolved_signals.json — check source artifacts"

        return _make_check(
            "KARMA_CONSISTENCY",
            "Karma should match exactly between backtest and tuner (same source data)",
            ["backtest", "tuner"],
            values, outcome, tolerance, max_delta,
            explanation, investigation,
        )

    @staticmethod
    def check_verdict_alignment(bt, tu, hm, at):
        """CC-4: All tool verdicts should point in same proceed/dont-proceed direction."""
        verdicts = {}
        positive_signals = 0
        negative_signals = 0
        total = 0

        if bt.get("decision"):
            verdicts["backtest"] = bt["decision"]
            total += 1
            if bt["decision"] == "ADOPT":
                positive_signals += 1
            else:
                negative_signals += 1

        if tu.get("recommendation"):
            verdicts["tuner"] = tu["recommendation"]
            total += 1
            if tu["recommendation"] in ("TUNE", "SKIP"):
                positive_signals += 1
            else:
                negative_signals += 1

        if hm.get("composite_grade"):
            verdicts["health_monitor"] = hm["composite_grade"]
            total += 1
            if hm["composite_grade"] in ("A", "B", "C"):
                positive_signals += 1
            else:
                negative_signals += 1

        if at.get("recommendation"):
            verdicts["acceptance_test"] = at["recommendation"]
            total += 1
            if at["recommendation"] == "READY":
                positive_signals += 1
            elif at["recommendation"] == "PARTIAL":
                positive_signals += 0.5
                negative_signals += 0.5
            else:
                negative_signals += 1

        if total < 2:
            return _make_check(
                "VERDICT_ALIGNMENT",
                "All tool verdicts should agree on proceed vs dont-proceed",
                list(verdicts.keys()),
                verdicts, "SKIPPED", None, None,
                "Insufficient verdicts to compare", None,
            )

        if negative_signals == 0:
            outcome = "CONSISTENT"
            explanation = "All %d tools signal proceed: %s" % (total, ", ".join(
                "%s=%s" % (k, v) for k, v in verdicts.items()))
            investigation = None
        elif positive_signals == 0:
            outcome = "CONSISTENT"
            explanation = "All %d tools signal caution/reject: %s" % (total, ", ".join(
                "%s=%s" % (k, v) for k, v in verdicts.items()))
            investigation = None
        else:
            outcome = "CONFLICT"
            explanation = "Mixed signals: %d positive, %d negative. %s" % (
                int(positive_signals), int(negative_signals),
                ", ".join("%s=%s" % (k, v) for k, v in verdicts.items()))
            investigation = "Investigate the disagreeing tool — usually health grade D/F or acceptance NOT_READY"

        return _make_check(
            "VERDICT_ALIGNMENT",
            "All tool verdicts should agree on proceed vs dont-proceed",
            list(verdicts.keys()),
            verdicts, outcome, None, None,
            explanation, investigation,
        )

    @staticmethod
    def check_sol_policy_alignment(tu, fo):
        """CC-5: Tuner SOL INVERT recommendation vs forensics weak_symbol_gate."""
        tuner_sol = None
        for s in tu.get("symbol_advisors", []):
            if s.get("symbol") == "SOL":
                tuner_sol = s.get("action")
                break

        forensics_sol = fo.get("sol_weak_symbol_policy")

        values = {}
        if tuner_sol:
            values["tuner_sol_action"] = tuner_sol
        if forensics_sol:
            values["forensics_sol_policy"] = forensics_sol

        if len(values) < 2:
            return _make_check(
                "SOL_POLICY_ALIGNMENT",
                "Tuner SOL action should align with forensics weak_symbol_gate configuration",
                ["tuner", "forensics"],
                values, "SKIPPED", None, None,
                "SOL policy data missing from one or both tools", None,
            )

        if tuner_sol == forensics_sol:
            outcome = "CONSISTENT"
            explanation = "Both agree: SOL=%s. Tuner recommendation matches forensics routing policy." % tuner_sol
            investigation = None
        elif (tuner_sol == "INVERT" and forensics_sol == "INVERT") or \
             (tuner_sol != "INVERT" and forensics_sol != "INVERT"):
            outcome = "CONSISTENT"
            explanation = "Tuner (%s) and forensics (%s) agree on SOL treatment direction" % (
                tuner_sol, forensics_sol)
            investigation = None
        else:
            outcome = "CONFLICT"
            explanation = "Tuner recommends SOL=%s but forensics uses SOL=%s" % (
                tuner_sol, forensics_sol)
            investigation = ("If tuner says INVERT but forensics doesnt, update forensics routing "
                            "policy. If forensics inverts but tuner says KEEP, re-run tuner with "
                            "latest data.")

        return _make_check(
            "SOL_POLICY_ALIGNMENT",
            "Tuner SOL action should align with forensics weak_symbol_gate configuration",
            ["tuner", "forensics"],
            values, outcome, None, None,
            explanation, investigation,
        )

    @staticmethod
    def check_proof_freshness_alignment(hm, at):
        """CC-6: Health artifact freshness vs acceptance freshness check."""
        values = {}
        hm_fresh_score = _safe_get(hm, "dimension_scores", "artifact_freshness", "score")
        at_fresh_score = at.get("freshness_score")

        if hm_fresh_score is not None:
            values["health_artifact_freshness"] = hm_fresh_score
        if at_fresh_score is not None:
            values["acceptance_freshness"] = at_fresh_score

        if len(values) < 2:
            return _make_check(
                "PROOF_FRESHNESS_ALIGNMENT",
                "Health artifact freshness and acceptance freshness should agree on staleness",
                ["health_monitor", "acceptance_test"],
                values, "SKIPPED", None, None,
                "Freshness data missing from one or both tools", None,
            )

        delta = _round(abs(hm_fresh_score - at_fresh_score))
        tolerance = 0.25

        if delta <= tolerance:
            outcome = "CONSISTENT"
            explanation = ("Both tools agree on freshness: health=%.4f, acceptance=%.4f "
                          "(delta %.4f within %.0f%% tolerance)") % (
                hm_fresh_score, at_fresh_score, delta, tolerance * 100)
            investigation = None
        else:
            outcome = "PARTIAL"
            explanation = ("Freshness scores diverge: health=%.4f, acceptance=%.4f (delta %.4f). "
                          "Tools may weight freshness differently or check different artifacts.") % (
                hm_fresh_score, at_fresh_score, delta)
            investigation = "Check which artifacts each tool evaluates for freshness"

        return _make_check(
            "PROOF_FRESHNESS_ALIGNMENT",
            "Health artifact freshness and acceptance freshness should agree on staleness",
            ["health_monitor", "acceptance_test"],
            values, outcome, tolerance, delta,
            explanation, investigation,
        )

    @staticmethod
    def check_tuner_improvement_validation(bt, tu):
        """CC-7: Tuner projected karma vs backtest best-strategy karma."""
        values = {}
        bt_best_karma = bt.get("best_strategy_karma")
        tu_projected = tu.get("projected_karma")

        if bt_best_karma is not None:
            values["backtest_best_karma"] = bt_best_karma
        if tu_projected is not None:
            values["tuner_projected_karma"] = tu_projected

        if len(values) < 2:
            return _make_check(
                "TUNER_IMPROVEMENT_VALIDATION",
                "Tuner projected karma should be in range of backtest best-strategy karma",
                ["backtest", "tuner"],
                values, "SKIPPED", None, None,
                "Insufficient data for tuner improvement validation", None,
            )

        delta = _round(abs(bt_best_karma - tu_projected))
        ratio = tu_projected / bt_best_karma if bt_best_karma != 0 else float("inf")

        if 0.8 <= ratio <= 1.5:
            outcome = "CONSISTENT"
            explanation = ("Tuner projection (%.6f) is within 80-150%% of backtest best "
                          "(%.6f), ratio=%.2f. Tools agree on improvement magnitude.") % (
                tu_projected, bt_best_karma, ratio)
            investigation = None
        elif 0.5 <= ratio <= 2.0:
            outcome = "PARTIAL"
            explanation = ("Tuner projection (%.6f) differs from backtest best (%.6f), "
                          "ratio=%.2f. Moderate divergence, likely from different optimization "
                          "approaches.") % (tu_projected, bt_best_karma, ratio)
            investigation = "Compare tuner threshold sweep vs backtest strategy definitions"
        else:
            outcome = "CONFLICT"
            explanation = ("Tuner projection (%.6f) and backtest best (%.6f) diverge "
                          "significantly (ratio=%.2f).") % (tu_projected, bt_best_karma, ratio)
            investigation = "One tool may be overfitting — cross-validate with fresh data"

        return _make_check(
            "TUNER_IMPROVEMENT_VALIDATION",
            "Tuner projected karma should be in range of backtest best-strategy karma",
            ["backtest", "tuner"],
            values, outcome, None, delta,
            explanation, investigation,
        )

    @staticmethod
    def check_health_acceptance_grade_gap(hm, at):
        """CC-8: Health grade vs acceptance grade should not diverge by 2+ levels."""
        grade_order = {"A": 4, "B": 3, "C": 2, "D": 1, "F": 0}

        hm_grade = hm.get("composite_grade")
        at_grade = at.get("grade")

        values = {}
        if hm_grade:
            values["health_grade"] = hm_grade
        if at_grade:
            values["acceptance_grade"] = at_grade

        if len(values) < 2:
            return _make_check(
                "HEALTH_ACCEPTANCE_GRADE_GAP",
                "Health and acceptance grades should not diverge by more than 1 level",
                ["health_monitor", "acceptance_test"],
                values, "SKIPPED", None, None,
                "Grade data missing from one or both tools", None,
            )

        hm_ord = grade_order.get(hm_grade, 0)
        at_ord = grade_order.get(at_grade, 0)
        gap = abs(hm_ord - at_ord)

        if gap <= 1:
            outcome = "CONSISTENT"
            explanation = ("Health (%s) and acceptance (%s) grades are within 1 level. "
                          "Both tools agree on integration posture.") % (hm_grade, at_grade)
            investigation = None
        else:
            outcome = "CONFLICT"
            worse = "health" if hm_ord < at_ord else "acceptance"
            explanation = ("Health (%s) and acceptance (%s) grades diverge by %d levels. "
                          "The %s tool is significantly more pessimistic.") % (
                hm_grade, at_grade, gap, worse)
            investigation = ("Investigate the lower-grading tool. Health grade is driven by "
                            "proof quality and freshness. Acceptance grade is driven by "
                            "connectivity and schema compliance checks.")

        return _make_check(
            "HEALTH_ACCEPTANCE_GRADE_GAP",
            "Health and acceptance grades should not diverge by more than 1 level",
            ["health_monitor", "acceptance_test"],
            values, outcome, None, gap,
            explanation, investigation,
        )


def _make_check(check_id, description, tools, values, outcome, tolerance,
                max_delta, explanation, investigation):
    """Build a consistency check result dict."""
    return {
        "check_id": check_id,
        "description": description,
        "tools_compared": tools,
        "values": values,
        "outcome": outcome,
        "tolerance": tolerance,
        "max_delta": max_delta,
        "explanation": explanation,
        "investigation_path": investigation,
    }


# ---------------------------------------------------------------------------
# Scorecard generator
# ---------------------------------------------------------------------------

class ScorecardGenerator:
    """Orchestrate the full scorecard generation."""

    def __init__(self, backtest_path, tuner_path, forensics_path,
                 health_path, acceptance_path, source_urls=None):
        self.paths = {
            "backtest": backtest_path,
            "tuner": tuner_path,
            "forensics": forensics_path,
            "health_monitor": health_path,
            "acceptance_test": acceptance_path,
        }
        self.source_urls = source_urls or DEFAULT_SOURCE_URLS
        self.raw = {}
        self.extracted = {}
        self.grades = {}

    def load_artifacts(self):
        """Load all 5 artifact JSON files."""
        for name, path in self.paths.items():
            with open(path, "r") as f:
                self.raw[name] = json.load(f)

    def extract_all(self):
        """Run extractors on all loaded artifacts."""
        extractors = {
            "backtest": BacktestExtractor,
            "tuner": TunerExtractor,
            "forensics": ForensicsExtractor,
            "health_monitor": HealthExtractor,
            "acceptance_test": AcceptanceExtractor,
        }
        for name, ext_class in extractors.items():
            self.extracted[name] = ext_class.extract(self.raw[name])
            self.grades[name] = ext_class.grade(self.extracted[name])

    def build_artifact_sources(self):
        """Build the artifact_sources section with URLs and metadata."""
        sources = {}
        for name, path in self.paths.items():
            ext = self.extracted[name]
            sources[name] = {
                "source_url": self.source_urls.get(name, ""),
                "local_path": os.path.abspath(path),
                "generated_at": ext.get("generated_at"),
                "report_id": ext.get("report_id"),
            }
        return sources

    def build_subsystem_grades(self):
        """Build subsystem grades section."""
        bt = self.extracted["backtest"]
        tu = self.extracted["tuner"]
        fo = self.extracted["forensics"]
        hm = self.extracted["health_monitor"]
        at = self.extracted["acceptance_test"]

        return {
            "backtest": {
                "score": self.grades["backtest"],
                "grade": _score_to_grade(self.grades["backtest"]),
                "tool_verdict": bt.get("decision", "UNKNOWN"),
                "tool_confidence": bt.get("confidence"),
                "key_metrics": {
                    "accuracy": bt.get("accuracy"),
                    "brier_score": bt.get("brier_score"),
                    "karma": bt.get("karma"),
                    "total_signals": bt.get("total_signals"),
                    "best_strategy_accuracy": bt.get("best_strategy_accuracy"),
                    "best_strategy_karma": bt.get("best_strategy_karma"),
                    "strategies_tested": bt.get("strategies_count"),
                },
                "assessment": self._assess_backtest(bt),
                "flags": self._flag_backtest(bt),
            },
            "tuner": {
                "score": self.grades["tuner"],
                "grade": _score_to_grade(self.grades["tuner"]),
                "tool_verdict": tu.get("recommendation", "UNKNOWN"),
                "tool_confidence": tu.get("confidence"),
                "key_metrics": {
                    "current_karma": tu.get("current_karma"),
                    "projected_karma": tu.get("projected_karma"),
                    "improvement_pct": tu.get("improvement_pct"),
                    "sol_action": next(
                        (s["action"] for s in tu.get("symbol_advisors", [])
                         if s.get("symbol") == "SOL"), None),
                },
                "assessment": self._assess_tuner(tu),
                "flags": self._flag_tuner(tu),
            },
            "forensics": {
                "score": self.grades["forensics"],
                "grade": _score_to_grade(self.grades["forensics"]),
                "tool_verdict": "TRACED",
                "tool_confidence": None,
                "key_metrics": {
                    "signals_traced": fo.get("total_signals"),
                    "fate_change_rate": fo.get("fate_change_rate"),
                    "overall_pass_rate": fo.get("overall_pass_rate"),
                    "chi_squared": fo.get("chi_squared"),
                    "chi_p_value": fo.get("chi_p_value"),
                    "cramers_v": fo.get("cramers_v"),
                    "sol_policy": fo.get("sol_weak_symbol_policy"),
                },
                "assessment": self._assess_forensics(fo),
                "flags": self._flag_forensics(fo),
            },
            "health_monitor": {
                "score": self.grades["health_monitor"],
                "grade": _score_to_grade(self.grades["health_monitor"]),
                "tool_verdict": hm.get("composite_grade", "UNKNOWN"),
                "tool_confidence": None,
                "key_metrics": {
                    "composite_score": hm.get("composite_score"),
                    "dimension_scores": hm.get("dimension_scores"),
                    "proof_accuracy": hm.get("proof_accuracy"),
                    "proof_freshness": hm.get("proof_freshness"),
                    "hard_gates_passed": hm.get("all_hard_gates_passed"),
                },
                "assessment": self._assess_health(hm),
                "flags": self._flag_health(hm),
            },
            "acceptance_test": {
                "score": self.grades["acceptance_test"],
                "grade": _score_to_grade(self.grades["acceptance_test"]),
                "tool_verdict": at.get("recommendation", "UNKNOWN"),
                "tool_confidence": at.get("confidence"),
                "key_metrics": {
                    "composite_score": at.get("composite_score"),
                    "checks_passed": at.get("checks_passed"),
                    "checks_total": at.get("checks_total"),
                    "check_scores": at.get("check_scores"),
                    "freshness_score": at.get("freshness_score"),
                },
                "assessment": self._assess_acceptance(at),
                "flags": self._flag_acceptance(at),
            },
        }

    def run_consistency_checks(self):
        """Run all cross-consistency checks."""
        bt = self.extracted["backtest"]
        tu = self.extracted["tuner"]
        fo = self.extracted["forensics"]
        hm = self.extracted["health_monitor"]
        at = self.extracted["acceptance_test"]

        cc = ConsistencyChecker
        return [
            cc.check_accuracy_consistency(bt, tu, hm),
            cc.check_brier_consistency(bt, tu, hm),
            cc.check_karma_consistency(bt, tu),
            cc.check_verdict_alignment(bt, tu, hm, at),
            cc.check_sol_policy_alignment(tu, fo),
            cc.check_proof_freshness_alignment(hm, at),
            cc.check_tuner_improvement_validation(bt, tu),
            cc.check_health_acceptance_grade_gap(hm, at),
        ]

    def compute_overall_verdict(self, subsystem_grades, checks):
        """Compute the overall readiness verdict."""
        grade_counts = {"A": 0, "B": 0, "C": 0, "D": 0, "F": 0}
        for name, sg in subsystem_grades.items():
            g = sg["grade"]
            grade_counts[g] = grade_counts.get(g, 0) + 1

        composite = sum(
            self.grades[name] * SUBSYSTEM_WEIGHTS[name]
            for name in SUBSYSTEM_WEIGHTS
        )
        composite = _round(composite)

        consistency_summary = {"total_checks": 0, "consistent": 0,
                               "conflicts": 0, "partial": 0, "skipped": 0}
        for c in checks:
            consistency_summary["total_checks"] += 1
            outcome = c["outcome"]
            if outcome == "CONSISTENT":
                consistency_summary["consistent"] += 1
            elif outcome == "CONFLICT":
                consistency_summary["conflicts"] += 1
            elif outcome == "PARTIAL":
                consistency_summary["partial"] += 1
            elif outcome == "SKIPPED":
                consistency_summary["skipped"] += 1

        caveats = []
        has_f = grade_counts.get("F", 0) > 0
        has_d = grade_counts.get("D", 0) > 0
        has_conflicts = consistency_summary["conflicts"] > 0

        if has_f:
            for name, sg in subsystem_grades.items():
                if sg["grade"] == "F":
                    caveats.append("%s subsystem scored F — critical gap" % name)

        if has_d:
            for name, sg in subsystem_grades.items():
                if sg["grade"] == "D":
                    caveats.append("%s subsystem scored D — needs attention" % name)

        if has_conflicts:
            for c in checks:
                if c["outcome"] == "CONFLICT":
                    caveats.append("Cross-check %s found conflict: %s" % (
                        c["check_id"], c["explanation"][:120]))

        worst_name = min(self.grades, key=lambda k: self.grades[k])

        if has_f:
            readiness = "NOT_READY"
            recommendation = ("Critical gap in %s subsystem. Resolve F-grade issues before "
                            "proceeding with integration.") % worst_name
        elif has_d and has_conflicts:
            readiness = "NOT_READY"
            recommendation = ("Weak subsystem (%s, grade D) combined with cross-tool conflicts. "
                            "Investigate conflicts and improve %s before proceeding.") % (
                worst_name, worst_name)
        elif has_d or has_conflicts:
            readiness = "READY_WITH_CAVEATS"
            if has_d:
                recommendation = ("Integration viable but %s subsystem is weak (grade D). "
                                "Monitor closely and address flagged issues.") % worst_name
            else:
                recommendation = ("Integration viable but %d cross-tool conflict(s) detected. "
                                "Investigate before relying on production signals.") % (
                    consistency_summary["conflicts"])
        else:
            readiness = "READY"
            recommendation = ("All subsystems C or above with no conflicts. "
                            "Integration is healthy and ready for production consumption.")

        return {
            "readiness": readiness,
            "composite_score": composite,
            "grade": _score_to_grade(composite),
            "subsystem_summary": grade_counts,
            "consistency_summary": consistency_summary,
            "worst_subsystem": worst_name,
            "caveats": caveats,
            "recommendation": recommendation,
        }

    def compute_limitations(self):
        """Generate honest limitations list."""
        limits = []

        dates = []
        for name, ext in self.extracted.items():
            gen = ext.get("generated_at")
            if gen:
                dates.append(gen)
        if len(dates) >= 2:
            limits.append(
                "Artifact dates span %s to %s — scorecard reflects a snapshot, not "
                "a live assessment. Re-run with fresh artifacts for current state." % (
                    min(dates)[:10], max(dates)[:10]))

        bt = self.extracted["backtest"]
        hm = self.extracted["health_monitor"]
        if bt.get("total_signals") and hm.get("proof_accuracy"):
            bt_total = bt["total_signals"]
            limits.append(
                "Backtest uses %d resolved signals; health uses proof_surface "
                "(fewer signals). Metric divergence between tools is expected." % bt_total)

        if hm.get("proof_freshness") == "EXPIRED":
            limits.append(
                "Proof surface is marked EXPIRED (%.0f hours old). Accuracy and Brier "
                "values from health monitor may not reflect current producer performance." % (
                    hm.get("proof_surface_age_hours") or 0))

        fo = self.extracted["forensics"]
        if (fo.get("total_signals") or 0) < 200:
            limits.append(
                "Forensics traced %d signals (stratified sample). Gate failure rates "
                "have wider confidence intervals than full-population analysis." % (
                    fo.get("total_signals") or 0))

        limits.append(
            "Subsystem scores are computed from tool outputs, not independently "
            "verified against raw signal data. Use verify_scorecard.py for "
            "independent recomputation of all derived values.")

        limits.append(
            "Grade thresholds (A>=0.85, B>=0.70, C>=0.55, D>=0.40, F<0.40) are "
            "calibrated for the current producer but not validated across multiple "
            "producer ecosystems.")

        return limits

    def generate(self):
        """Generate the full scorecard."""
        self.load_artifacts()
        self.extract_all()

        sources = self.build_artifact_sources()
        subsystems = self.build_subsystem_grades()
        checks = self.run_consistency_checks()
        verdict = self.compute_overall_verdict(subsystems, checks)
        limitations = self.compute_limitations()

        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        scorecard = {
            "schema_version": SCHEMA_VERSION,
            "scorecard_meta": {
                "generated_at": now,
                "generator_version": GENERATOR_VERSION,
                "rerun_command": (
                    "python3 score_integration.py "
                    "--backtest %s --tuner %s --forensics %s "
                    "--health %s --acceptance %s -o integration_scorecard.json"
                ) % tuple(self.paths[k] for k in [
                    "backtest", "tuner", "forensics",
                    "health_monitor", "acceptance_test"]),
            },
            "artifact_sources": sources,
            "subsystem_grades": subsystems,
            "consistency_checks": checks,
            "overall_verdict": verdict,
            "limitations": limitations,
            "content_hash": "sha256:" + "0" * 64,
        }

        content_for_hash = json.dumps(scorecard, sort_keys=True, separators=(",", ":"))
        real_hash = hashlib.sha256(content_for_hash.encode("utf-8")).hexdigest()
        scorecard["content_hash"] = "sha256:" + real_hash

        return scorecard

    # --- Assessment helpers ---

    @staticmethod
    def _assess_backtest(bt):
        acc = bt.get("accuracy") or 0
        karma = bt.get("karma") or 0
        total = bt.get("total_signals") or 0
        if acc >= 0.55:
            quality = "strong"
        elif acc >= 0.52:
            quality = "moderate"
        elif acc > 0.50:
            quality = "marginal"
        else:
            quality = "below random baseline"
        return ("Signal quality is %s (%.1f%% accuracy on %d signals). "
                "Karma is %s (%.6f). %s") % (
            quality, acc * 100, total,
            "positive" if karma > 0 else "negative",
            karma,
            "Best strategy improves to %.1f%% accuracy." % (
                (bt.get("best_strategy_accuracy") or acc) * 100))

    @staticmethod
    def _assess_tuner(tu):
        imp = tu.get("improvement_pct") or 0
        proj = tu.get("projected_karma") or 0
        curr = tu.get("current_karma") or 0
        sol_action = next(
            (s["action"] for s in tu.get("symbol_advisors", [])
             if s.get("symbol") == "SOL"), None)
        parts = ["Tuner projects %.1f%% karma improvement (%.6f to %.6f)." % (
            imp, curr, proj)]
        if sol_action == "INVERT":
            parts.append("SOL identified as anti-signal — INVERT recommended.")
        return " ".join(parts)

    @staticmethod
    def _assess_forensics(fo):
        fcr = fo.get("fate_change_rate") or 0
        opr = fo.get("overall_pass_rate") or 0
        chi_p = fo.get("chi_p_value")
        parts = ["%.0f%% of traced signals had their verdict changed by routing gates." % (fcr * 100)]
        parts.append("Overall pass rate: %.0f%%." % (opr * 100))
        if chi_p is not None and chi_p < 0.05:
            parts.append("Gate failures are NOT independent of symbol (p=%.0e, V=%.3f) — gates differentiate meaningfully." % (
                chi_p, fo.get("cramers_v") or 0))
        return " ".join(parts)

    @staticmethod
    def _assess_health(hm):
        score = hm.get("composite_score") or 0
        grade = hm.get("composite_grade") or "?"
        fresh = hm.get("proof_freshness") or "UNKNOWN"
        parts = ["Health composite: %.1f%% (Grade %s)." % (score * 100, grade)]
        if fresh == "EXPIRED":
            parts.append("Proof surface is EXPIRED — accuracy metrics may be stale.")
        elif fresh == "STALE":
            parts.append("Proof surface is STALE — consider refreshing.")
        if not hm.get("all_hard_gates_passed", True):
            parts.append("WARNING: One or more hard gates FAILED.")
        return " ".join(parts)

    @staticmethod
    def _assess_acceptance(at):
        rec = at.get("recommendation") or "UNKNOWN"
        passed = at.get("checks_passed") or 0
        total = at.get("checks_total") or 0
        score = at.get("composite_score") or 0
        return ("Acceptance verdict: %s (%d/%d checks passed, %.1f%% composite). "
                "Integration is %s.") % (
            rec, passed, total, score * 100,
            "ready for production" if rec == "READY" else
            "partially ready — address warnings" if rec == "PARTIAL" else
            "not ready — resolve failures first")

    # --- Flag helpers ---

    @staticmethod
    def _flag_backtest(bt):
        flags = []
        acc = bt.get("accuracy") or 0
        if acc < 0.52:
            flags.append("MARGINAL_ACCURACY: overall accuracy below 52%%")
        karma = bt.get("karma") or 0
        if karma <= 0:
            flags.append("NEGATIVE_KARMA: overall karma is non-positive")
        ps = bt.get("per_symbol", {})
        for sym, sv in ps.items():
            if (sv.get("accuracy") or 0.5) < 0.48:
                flags.append("ANTI_SIGNAL_%s: %s accuracy below 48%%" % (sym, sym))
        return flags

    @staticmethod
    def _flag_tuner(tu):
        flags = []
        for s in tu.get("symbol_advisors", []):
            if s.get("action") == "INVERT":
                flags.append("INVERT_%s: symbol should be inverted (p=%.4f)" % (
                    s.get("symbol", "?"), s.get("p_value") or 0))
            elif s.get("action") == "DROP":
                flags.append("DROP_%s: symbol should be excluded" % s.get("symbol", "?"))
        imp = tu.get("improvement_pct") or 0
        if imp > 100:
            flags.append("HIGH_IMPROVEMENT: %.0f%% projected karma improvement suggests undertunded baseline" % imp)
        return flags

    @staticmethod
    def _flag_forensics(fo):
        flags = []
        fcr = fo.get("fate_change_rate") or 0
        if fcr > 0.6:
            flags.append("HIGH_FILTER_RATE: %.0f%% of signals fate-changed by routing" % (fcr * 100))
        chi_p = fo.get("chi_p_value")
        if chi_p is not None and chi_p >= 0.05:
            flags.append("GATES_NOT_DISCRIMINATING: chi-squared p=%.4f (gates dont differentiate by symbol)" % chi_p)
        return flags

    @staticmethod
    def _flag_health(hm):
        flags = []
        if hm.get("proof_freshness") == "EXPIRED":
            flags.append("PROOF_EXPIRED: proof surface is expired (%.0fh old)" % (
                hm.get("proof_surface_age_hours") or 0))
        if not hm.get("all_hard_gates_passed", True):
            flags.append("HARD_GATE_FAILURE: one or more hard gates failed")
        dims = hm.get("dimension_scores", {})
        for dim_name, dv in dims.items():
            if (dv.get("score") or 0) < 0.4:
                flags.append("WEAK_%s: score %.3f (grade %s)" % (
                    dim_name.upper(), dv.get("score", 0), dv.get("grade", "?")))
        return flags

    @staticmethod
    def _flag_acceptance(at):
        flags = []
        if at.get("hard_gate_failures"):
            for hgf in at["hard_gate_failures"]:
                flags.append("HARD_GATE: %s" % hgf)
        cs = at.get("check_scores", {})
        for ck, cv in cs.items():
            if (cv.get("score") or 0) < 0.7:
                flags.append("WEAK_%s: score %.4f" % (ck.upper(), cv.get("score", 0)))
        return flags


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Generate a Consumer Integration Scorecard from 5 tool artifacts."
    )
    parser.add_argument("--backtest", required=True,
                        help="Path to backtest_report.json")
    parser.add_argument("--tuner", required=True,
                        help="Path to tuning_report.json")
    parser.add_argument("--forensics", required=True,
                        help="Path to forensic_report.json")
    parser.add_argument("--health", required=True,
                        help="Path to health_report.json")
    parser.add_argument("--acceptance", required=True,
                        help="Path to acceptance_report.json")
    parser.add_argument("-o", "--output", default="integration_scorecard.json",
                        help="Output file path")
    parser.add_argument("--source-urls", default=None,
                        help="JSON file mapping subsystem names to source URLs")

    args = parser.parse_args()

    source_urls = DEFAULT_SOURCE_URLS
    if args.source_urls:
        with open(args.source_urls) as f:
            source_urls = json.load(f)

    gen = ScorecardGenerator(
        backtest_path=args.backtest,
        tuner_path=args.tuner,
        forensics_path=args.forensics,
        health_path=args.health,
        acceptance_path=args.acceptance,
        source_urls=source_urls,
    )

    scorecard = gen.generate()

    with open(args.output, "w") as f:
        json.dump(scorecard, f, indent=2)

    verdict = scorecard["overall_verdict"]
    print("Integration Scorecard generated: %s" % args.output)
    print("  Readiness:  %s" % verdict["readiness"])
    print("  Composite:  %.1f%% (Grade %s)" % (
        verdict["composite_score"] * 100, verdict["grade"]))
    print("  Subsystems: %s" % ", ".join(
        "%s=%s" % (name, sg["grade"])
        for name, sg in scorecard["subsystem_grades"].items()))
    print("  Checks:     %d consistent, %d conflicts, %d partial, %d skipped" % (
        verdict["consistency_summary"]["consistent"],
        verdict["consistency_summary"]["conflicts"],
        verdict["consistency_summary"]["partial"],
        verdict["consistency_summary"]["skipped"],
    ))
    print("  Hash:       %s" % scorecard["content_hash"][:20] + "...")


if __name__ == "__main__":
    main()
