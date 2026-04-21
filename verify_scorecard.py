#!/usr/bin/env python3
"""Zero-trust verifier for Consumer Integration Scorecard.

Independently recomputes every derived value in the scorecard and checks
structural integrity, cross-consistency logic, and content hash.

Usage:
    python3 verify_scorecard.py scorecard.json \\
        --backtest  path/to/backtest_report.json \\
        --tuner     path/to/tuning_report.json \\
        --forensics path/to/forensic_report.json \\
        --health    path/to/health_report.json \\
        --acceptance path/to/acceptance_report.json
"""

import json
import hashlib
import sys
import os

SCHEMA_VERSION = "1.0.0"
GRADE_THRESHOLDS = [("A", 0.85), ("B", 0.70), ("C", 0.55), ("D", 0.40), ("F", 0.0)]
SUBSYSTEM_WEIGHTS = {
    "backtest": 0.25, "tuner": 0.15, "forensics": 0.15,
    "health_monitor": 0.25, "acceptance_test": 0.20,
}
REQUIRED_SUBSYSTEMS = ["backtest", "tuner", "forensics", "health_monitor", "acceptance_test"]
REQUIRED_TOP_KEYS = [
    "schema_version", "scorecard_meta", "artifact_sources",
    "subsystem_grades", "consistency_checks", "overall_verdict", "content_hash",
]
VALID_OUTCOMES = {"CONSISTENT", "CONFLICT", "PARTIAL", "SKIPPED"}
VALID_READINESS = {"READY", "READY_WITH_CAVEATS", "NOT_READY"}
VALID_GRADES = {"A", "B", "C", "D", "F"}


def _score_to_grade(score):
    for grade, threshold in GRADE_THRESHOLDS:
        if score >= threshold:
            return grade
    return "F"


def _safe_get(data, *keys, default=None):
    current = data
    for key in keys:
        if isinstance(current, dict):
            current = current.get(key, default)
        else:
            return default
        if current is None:
            return default
    return current


class ScorecardVerifier:
    """Zero-trust verifier with independent recomputation."""

    def __init__(self, scorecard, sources=None):
        self.sc = scorecard
        self.sources = sources or {}
        self.results = []

    def verify_all(self):
        """Run all verification categories."""
        self._verify_structure()
        self._verify_version()
        self._verify_meta()
        self._verify_artifact_sources()
        self._verify_subsystem_structure()
        self._verify_subsystem_grades()
        self._verify_subsystem_scores()
        self._verify_subsystem_flags()
        self._verify_consistency_structure()
        self._verify_consistency_outcomes()
        self._verify_consistency_logic()
        self._verify_verdict_structure()
        self._verify_verdict_readiness()
        self._verify_verdict_composite()
        self._verify_verdict_summary()
        self._verify_limitations()
        self._verify_content_hash()

        if self.sources:
            self._verify_source_accuracy()
            self._verify_source_karma()
            self._verify_source_verdicts()
            self._verify_cross_consistency_recompute()

        return self.results

    def _pass(self, category, check, detail=""):
        self.results.append({
            "category": category, "check": check,
            "passed": True, "detail": detail,
        })

    def _fail(self, category, check, detail=""):
        self.results.append({
            "category": category, "check": check,
            "passed": False, "detail": detail,
        })

    # --- Structure ---

    def _verify_structure(self):
        cat = "structure"
        if not isinstance(self.sc, dict):
            self._fail(cat, "is_dict", "Scorecard is not a dict")
            return

        self._pass(cat, "is_dict")

        for key in REQUIRED_TOP_KEYS:
            if key in self.sc:
                self._pass(cat, "has_%s" % key)
            else:
                self._fail(cat, "has_%s" % key, "Missing required key: %s" % key)

        extra = set(self.sc.keys()) - set(REQUIRED_TOP_KEYS) - {"limitations"}
        if extra:
            self._fail(cat, "no_extra_keys", "Unexpected keys: %s" % sorted(extra))
        else:
            self._pass(cat, "no_extra_keys")

    # --- Version ---

    def _verify_version(self):
        cat = "version"
        v = self.sc.get("schema_version")
        if v == SCHEMA_VERSION:
            self._pass(cat, "schema_version", "Version is %s" % v)
        else:
            self._fail(cat, "schema_version",
                       "Expected %s, got %s" % (SCHEMA_VERSION, v))

        gv = _safe_get(self.sc, "scorecard_meta", "generator_version")
        if gv == "1.0.0":
            self._pass(cat, "generator_version")
        else:
            self._fail(cat, "generator_version",
                       "Expected 1.0.0, got %s" % gv)

    # --- Meta ---

    def _verify_meta(self):
        cat = "meta"
        meta = self.sc.get("scorecard_meta", {})

        gen_at = meta.get("generated_at")
        if gen_at and isinstance(gen_at, str) and "T" in gen_at:
            self._pass(cat, "generated_at_format", gen_at)
        else:
            self._fail(cat, "generated_at_format",
                       "Invalid or missing generated_at: %s" % gen_at)

        rerun = meta.get("rerun_command")
        if rerun and "score_integration.py" in rerun:
            self._pass(cat, "rerun_command_present")
        else:
            self._fail(cat, "rerun_command_present",
                       "Missing or invalid rerun_command")

        if rerun and "--backtest" in rerun and "--tuner" in rerun:
            self._pass(cat, "rerun_has_all_args")
        else:
            self._fail(cat, "rerun_has_all_args",
                       "Rerun command missing required arguments")

    # --- Artifact sources ---

    def _verify_artifact_sources(self):
        cat = "artifact_sources"
        sources = self.sc.get("artifact_sources", {})

        for name in REQUIRED_SUBSYSTEMS:
            if name in sources:
                self._pass(cat, "has_%s" % name)
                src = sources[name]
                if src.get("source_url"):
                    self._pass(cat, "%s_has_url" % name)
                else:
                    self._fail(cat, "%s_has_url" % name, "Missing source_url")
                if src.get("local_path"):
                    self._pass(cat, "%s_has_path" % name)
                else:
                    self._fail(cat, "%s_has_path" % name, "Missing local_path")
            else:
                self._fail(cat, "has_%s" % name,
                           "Missing artifact source: %s" % name)

    # --- Subsystem structure ---

    def _verify_subsystem_structure(self):
        cat = "subsystem_structure"
        subs = self.sc.get("subsystem_grades", {})

        for name in REQUIRED_SUBSYSTEMS:
            if name not in subs:
                self._fail(cat, "has_%s" % name, "Missing subsystem: %s" % name)
                continue
            self._pass(cat, "has_%s" % name)

            sg = subs[name]
            for field in ["score", "grade", "tool_verdict", "key_metrics", "assessment"]:
                if field in sg:
                    self._pass(cat, "%s_has_%s" % (name, field))
                else:
                    self._fail(cat, "%s_has_%s" % (name, field),
                               "Missing %s.%s" % (name, field))

    # --- Subsystem grades ---

    def _verify_subsystem_grades(self):
        cat = "subsystem_grades"
        subs = self.sc.get("subsystem_grades", {})

        for name in REQUIRED_SUBSYSTEMS:
            sg = subs.get(name, {})
            score = sg.get("score")
            grade = sg.get("grade")

            if score is not None and isinstance(score, (int, float)):
                if 0 <= score <= 1:
                    self._pass(cat, "%s_score_range" % name, "%.6f" % score)
                else:
                    self._fail(cat, "%s_score_range" % name,
                               "Score out of range: %s" % score)
            else:
                self._fail(cat, "%s_score_range" % name,
                           "Score missing or not numeric")

            if grade in VALID_GRADES:
                self._pass(cat, "%s_grade_valid" % name)
            else:
                self._fail(cat, "%s_grade_valid" % name,
                           "Invalid grade: %s" % grade)

            if score is not None and grade:
                expected = _score_to_grade(score)
                if grade == expected:
                    self._pass(cat, "%s_grade_matches_score" % name,
                               "%.3f -> %s" % (score, grade))
                else:
                    self._fail(cat, "%s_grade_matches_score" % name,
                               "Score %.3f should be %s, got %s" % (
                                   score, expected, grade))

    # --- Subsystem scores recomputation ---

    def _verify_subsystem_scores(self):
        cat = "subsystem_scores"
        subs = self.sc.get("subsystem_grades", {})

        for name in REQUIRED_SUBSYSTEMS:
            sg = subs.get(name, {})
            km = sg.get("key_metrics", {})
            score = sg.get("score")
            if score is None:
                continue

            if name == "backtest":
                acc = km.get("accuracy") or 0.5
                karma = km.get("karma") or 0
                best_acc = km.get("best_strategy_accuracy") or acc
                total = km.get("total_signals") or 0

                base = max(0.0, min(1.0, (acc - 0.45) / 0.15))
                karma_bonus = 0.1 if karma > 0 else 0.0
                imp_bonus = 0.1 if (best_acc - acc) >= 0.03 else 0.0
                vol_bonus = 0.05 if total >= 5000 else 0.0
                expected = min(1.0, base * 0.75 + karma_bonus + imp_bonus + vol_bonus)
                expected = round(expected, 6)

                if abs(score - expected) < 0.001:
                    self._pass(cat, "backtest_score_recomputed",
                               "%.6f matches expected %.6f" % (score, expected))
                else:
                    self._fail(cat, "backtest_score_recomputed",
                               "%.6f != expected %.6f" % (score, expected))

            elif name == "health_monitor":
                hm_comp = km.get("composite_score")
                if hm_comp is not None and abs(score - hm_comp) < 0.001:
                    self._pass(cat, "health_score_passthrough",
                               "%.6f matches health composite %.6f" % (score, hm_comp))
                else:
                    self._fail(cat, "health_score_passthrough",
                               "%.6f != health composite %s" % (score, hm_comp))

            elif name == "acceptance_test":
                at_comp = km.get("composite_score")
                if at_comp is not None and abs(score - at_comp) < 0.001:
                    self._pass(cat, "acceptance_score_passthrough",
                               "%.6f matches acceptance composite %.6f" % (score, at_comp))
                else:
                    self._fail(cat, "acceptance_score_passthrough",
                               "%.6f != acceptance composite %s" % (score, at_comp))

    # --- Subsystem flags ---

    def _verify_subsystem_flags(self):
        cat = "subsystem_flags"
        subs = self.sc.get("subsystem_grades", {})

        for name in REQUIRED_SUBSYSTEMS:
            sg = subs.get(name, {})
            flags = sg.get("flags")
            if flags is not None and isinstance(flags, list):
                self._pass(cat, "%s_flags_is_list" % name,
                           "%d flags" % len(flags))
                for f in flags:
                    if isinstance(f, str) and len(f) > 0:
                        self._pass(cat, "%s_flag_valid" % name, f[:60])
                    else:
                        self._fail(cat, "%s_flag_valid" % name,
                                   "Invalid flag: %s" % repr(f))
            else:
                self._fail(cat, "%s_flags_is_list" % name,
                           "Missing or invalid flags field")

    # --- Consistency check structure ---

    def _verify_consistency_structure(self):
        cat = "consistency_structure"
        checks = self.sc.get("consistency_checks", [])

        if isinstance(checks, list):
            self._pass(cat, "is_list")
        else:
            self._fail(cat, "is_list", "consistency_checks is not a list")
            return

        if len(checks) >= 4:
            self._pass(cat, "min_four_checks", "%d checks" % len(checks))
        else:
            self._fail(cat, "min_four_checks",
                       "Only %d checks (need >= 4)" % len(checks))

        for i, c in enumerate(checks):
            prefix = "check_%d" % i
            for field in ["check_id", "description", "tools_compared",
                          "outcome", "explanation"]:
                if field in c:
                    self._pass(cat, "%s_has_%s" % (prefix, field))
                else:
                    self._fail(cat, "%s_has_%s" % (prefix, field),
                               "Check %d missing %s" % (i, field))

            tools = c.get("tools_compared", [])
            if isinstance(tools, list) and len(tools) >= 2:
                self._pass(cat, "%s_tools_count" % prefix,
                           "%d tools" % len(tools))
            else:
                self._fail(cat, "%s_tools_count" % prefix,
                           "Need >= 2 tools_compared")

    # --- Consistency outcomes ---

    def _verify_consistency_outcomes(self):
        cat = "consistency_outcomes"
        checks = self.sc.get("consistency_checks", [])

        for c in checks:
            cid = c.get("check_id", "unknown")
            outcome = c.get("outcome")
            if outcome in VALID_OUTCOMES:
                self._pass(cat, "%s_outcome_valid" % cid, outcome)
            else:
                self._fail(cat, "%s_outcome_valid" % cid,
                           "Invalid outcome: %s" % outcome)

            if c.get("explanation"):
                self._pass(cat, "%s_has_explanation" % cid)
            else:
                self._fail(cat, "%s_has_explanation" % cid, "Missing explanation")

            if outcome == "CONFLICT" and not c.get("investigation_path"):
                self._fail(cat, "%s_conflict_has_investigation" % cid,
                           "CONFLICT outcome should have investigation_path")
            elif outcome == "CONFLICT":
                self._pass(cat, "%s_conflict_has_investigation" % cid)

    # --- Consistency logic ---

    def _verify_consistency_logic(self):
        cat = "consistency_logic"
        checks = self.sc.get("consistency_checks", [])

        check_map = {c["check_id"]: c for c in checks if "check_id" in c}

        acc_check = check_map.get("ACCURACY_CONSISTENCY", {})
        vals = acc_check.get("values", {})
        if len(vals) >= 2:
            v_list = list(vals.values())
            max_d = round(max(v_list) - min(v_list), 6)
            reported_d = acc_check.get("max_delta")
            if reported_d is not None and abs(max_d - reported_d) < 0.0001:
                self._pass(cat, "accuracy_delta_recomputed",
                           "%.6f matches" % max_d)
            else:
                self._fail(cat, "accuracy_delta_recomputed",
                           "Computed %.6f != reported %s" % (max_d, reported_d))

        brier_check = check_map.get("BRIER_CONSISTENCY", {})
        vals = brier_check.get("values", {})
        if len(vals) >= 2:
            v_list = list(vals.values())
            max_d = round(max(v_list) - min(v_list), 6)
            reported_d = brier_check.get("max_delta")
            if reported_d is not None and abs(max_d - reported_d) < 0.0001:
                self._pass(cat, "brier_delta_recomputed",
                           "%.6f matches" % max_d)
            else:
                self._fail(cat, "brier_delta_recomputed",
                           "Computed %.6f != reported %s" % (max_d, reported_d))

        karma_check = check_map.get("KARMA_CONSISTENCY", {})
        vals = karma_check.get("values", {})
        if "backtest" in vals and "tuner" in vals:
            delta = abs(vals["backtest"] - vals["tuner"])
            reported_d = karma_check.get("max_delta")
            if reported_d is not None and abs(delta - reported_d) < 0.000001:
                self._pass(cat, "karma_delta_recomputed")
            else:
                self._fail(cat, "karma_delta_recomputed",
                           "Computed %.6f != reported %s" % (delta, reported_d))

        verdict_check = check_map.get("VERDICT_ALIGNMENT", {})
        vals = verdict_check.get("values", {})
        if vals:
            positive = 0
            for tool, verdict in vals.items():
                if verdict in ("ADOPT", "TUNE", "SKIP", "READY", "A", "B", "C"):
                    positive += 1
            outcome = verdict_check.get("outcome")
            if positive == len(vals) and outcome == "CONSISTENT":
                self._pass(cat, "verdict_alignment_logic",
                           "All positive, correctly CONSISTENT")
            elif positive == 0 and outcome == "CONSISTENT":
                self._pass(cat, "verdict_alignment_logic",
                           "All negative, correctly CONSISTENT")
            elif 0 < positive < len(vals) and outcome == "CONFLICT":
                self._pass(cat, "verdict_alignment_logic",
                           "Mixed, correctly CONFLICT")
            elif positive == len(vals) and outcome != "CONSISTENT":
                self._fail(cat, "verdict_alignment_logic",
                           "All positive but outcome is %s" % outcome)
            else:
                self._pass(cat, "verdict_alignment_logic",
                           "Outcome %s with %d/%d positive" % (
                               outcome, positive, len(vals)))

        fresh_check = check_map.get("PROOF_FRESHNESS_ALIGNMENT", {})
        vals = fresh_check.get("values", {})
        if len(vals) >= 2:
            v_list = list(vals.values())
            delta = round(abs(max(v_list) - min(v_list)), 6)
            reported_d = fresh_check.get("max_delta")
            if reported_d is not None and abs(delta - reported_d) < 0.001:
                self._pass(cat, "freshness_delta_recomputed")
            else:
                self._fail(cat, "freshness_delta_recomputed",
                           "Computed %.6f != reported %s" % (delta, reported_d))

        grade_check = check_map.get("HEALTH_ACCEPTANCE_GRADE_GAP", {})
        vals = grade_check.get("values", {})
        grade_order = {"A": 4, "B": 3, "C": 2, "D": 1, "F": 0}
        if "health_grade" in vals and "acceptance_grade" in vals:
            gap = abs(grade_order.get(vals["health_grade"], 0) -
                     grade_order.get(vals["acceptance_grade"], 0))
            reported_gap = grade_check.get("max_delta")
            if reported_gap is not None and gap == reported_gap:
                self._pass(cat, "grade_gap_recomputed",
                           "Gap=%d matches" % gap)
            else:
                self._fail(cat, "grade_gap_recomputed",
                           "Computed %d != reported %s" % (gap, reported_gap))

        improvement_check = check_map.get("TUNER_IMPROVEMENT_VALIDATION", {})
        vals = improvement_check.get("values", {})
        if "backtest_best_karma" in vals and "tuner_projected_karma" in vals:
            bt_k = vals["backtest_best_karma"]
            tu_k = vals["tuner_projected_karma"]
            if bt_k != 0:
                ratio = tu_k / bt_k
                if 0.8 <= ratio <= 1.5 and improvement_check.get("outcome") == "CONSISTENT":
                    self._pass(cat, "improvement_ratio_logic",
                               "ratio=%.2f correctly CONSISTENT" % ratio)
                elif ratio > 1.5 or ratio < 0.8:
                    if improvement_check.get("outcome") in ("PARTIAL", "CONFLICT"):
                        self._pass(cat, "improvement_ratio_logic",
                                   "ratio=%.2f correctly flagged" % ratio)
                    else:
                        self._fail(cat, "improvement_ratio_logic",
                                   "ratio=%.2f should not be CONSISTENT" % ratio)
                else:
                    self._pass(cat, "improvement_ratio_logic")

    # --- Verdict structure ---

    def _verify_verdict_structure(self):
        cat = "verdict_structure"
        verdict = self.sc.get("overall_verdict", {})

        for field in ["readiness", "composite_score", "grade",
                      "subsystem_summary", "consistency_summary",
                      "caveats", "recommendation"]:
            if field in verdict:
                self._pass(cat, "has_%s" % field)
            else:
                self._fail(cat, "has_%s" % field, "Missing %s" % field)

    # --- Verdict readiness ---

    def _verify_verdict_readiness(self):
        cat = "verdict_readiness"
        verdict = self.sc.get("overall_verdict", {})
        readiness = verdict.get("readiness")

        if readiness in VALID_READINESS:
            self._pass(cat, "readiness_valid", readiness)
        else:
            self._fail(cat, "readiness_valid",
                       "Invalid readiness: %s" % readiness)

        summary = verdict.get("subsystem_summary", {})
        consistency = verdict.get("consistency_summary", {})
        has_f = summary.get("F", 0) > 0
        has_d = summary.get("D", 0) > 0
        has_conflicts = consistency.get("conflicts", 0) > 0

        if has_f and readiness != "NOT_READY":
            self._fail(cat, "f_grade_means_not_ready",
                       "F-grade subsystem but readiness is %s" % readiness)
        elif has_f:
            self._pass(cat, "f_grade_means_not_ready")

        if has_d and has_conflicts and readiness == "READY":
            self._fail(cat, "d_plus_conflict_not_ready",
                       "D-grade + conflicts but readiness is READY")
        elif has_d and has_conflicts:
            self._pass(cat, "d_plus_conflict_not_ready")

        if not has_f and not has_d and not has_conflicts:
            if readiness == "READY":
                self._pass(cat, "clean_means_ready")
            else:
                self._fail(cat, "clean_means_ready",
                           "No F/D/conflicts but readiness is %s" % readiness)

    # --- Verdict composite ---

    def _verify_verdict_composite(self):
        cat = "verdict_composite"
        verdict = self.sc.get("overall_verdict", {})
        subs = self.sc.get("subsystem_grades", {})

        expected = 0.0
        for name, weight in SUBSYSTEM_WEIGHTS.items():
            sg = subs.get(name, {})
            score = sg.get("score", 0)
            expected += score * weight
        expected = round(expected, 6)

        reported = verdict.get("composite_score")
        if reported is not None and abs(reported - expected) < 0.001:
            self._pass(cat, "composite_recomputed",
                       "%.6f matches expected %.6f" % (reported, expected))
        else:
            self._fail(cat, "composite_recomputed",
                       "%.6f != expected %.6f" % (reported or 0, expected))

        grade = verdict.get("grade")
        expected_grade = _score_to_grade(reported or 0)
        if grade == expected_grade:
            self._pass(cat, "composite_grade_matches",
                       "%.3f -> %s" % (reported or 0, grade))
        else:
            self._fail(cat, "composite_grade_matches",
                       "%.3f should be %s, got %s" % (
                           reported or 0, expected_grade, grade))

    # --- Verdict summary counts ---

    def _verify_verdict_summary(self):
        cat = "verdict_summary"
        verdict = self.sc.get("overall_verdict", {})
        subs = self.sc.get("subsystem_grades", {})
        checks = self.sc.get("consistency_checks", [])

        expected_grades = {"A": 0, "B": 0, "C": 0, "D": 0, "F": 0}
        for name, sg in subs.items():
            g = sg.get("grade", "F")
            expected_grades[g] = expected_grades.get(g, 0) + 1

        reported = verdict.get("subsystem_summary", {})
        if reported == expected_grades:
            self._pass(cat, "subsystem_counts_match",
                       str(expected_grades))
        else:
            self._fail(cat, "subsystem_counts_match",
                       "Expected %s, got %s" % (expected_grades, reported))

        expected_cons = {"total_checks": 0, "consistent": 0,
                        "conflicts": 0, "partial": 0, "skipped": 0}
        for c in checks:
            expected_cons["total_checks"] += 1
            o = c.get("outcome", "")
            if o == "CONSISTENT":
                expected_cons["consistent"] += 1
            elif o == "CONFLICT":
                expected_cons["conflicts"] += 1
            elif o == "PARTIAL":
                expected_cons["partial"] += 1
            elif o == "SKIPPED":
                expected_cons["skipped"] += 1

        reported_cons = verdict.get("consistency_summary", {})
        if reported_cons == expected_cons:
            self._pass(cat, "consistency_counts_match",
                       str(expected_cons))
        else:
            self._fail(cat, "consistency_counts_match",
                       "Expected %s, got %s" % (expected_cons, reported_cons))

        worst = verdict.get("worst_subsystem")
        if worst:
            worst_score = subs.get(worst, {}).get("score", 1)
            actual_worst = min(subs, key=lambda k: subs[k].get("score", 1))
            if worst == actual_worst:
                self._pass(cat, "worst_subsystem_correct",
                           "%s (%.3f)" % (worst, worst_score))
            else:
                self._fail(cat, "worst_subsystem_correct",
                           "Reported %s but %s has lower score" % (
                               worst, actual_worst))

        caveats = verdict.get("caveats", [])
        if isinstance(caveats, list):
            self._pass(cat, "caveats_is_list", "%d caveats" % len(caveats))
        else:
            self._fail(cat, "caveats_is_list", "Not a list")

        rec = verdict.get("recommendation")
        if rec and isinstance(rec, str) and len(rec) > 10:
            self._pass(cat, "has_recommendation")
        else:
            self._fail(cat, "has_recommendation", "Missing or too short")

    # --- Limitations ---

    def _verify_limitations(self):
        cat = "limitations"
        lims = self.sc.get("limitations", [])
        if isinstance(lims, list) and len(lims) >= 1:
            self._pass(cat, "has_limitations", "%d limitations" % len(lims))
        else:
            self._fail(cat, "has_limitations",
                       "No limitations listed (expected honest self-assessment)")

        for i, lim in enumerate(lims):
            if isinstance(lim, str) and len(lim) > 20:
                self._pass(cat, "limitation_%d_valid" % i)
            else:
                self._fail(cat, "limitation_%d_valid" % i,
                           "Too short or invalid: %s" % repr(lim))

    # --- Content hash ---

    def _verify_content_hash(self):
        cat = "content_hash"
        reported = self.sc.get("content_hash", "")

        if reported.startswith("sha256:") and len(reported) == 71:
            self._pass(cat, "format_valid")
        else:
            self._fail(cat, "format_valid",
                       "Invalid hash format: %s" % reported[:30])
            return

        sc_copy = json.loads(json.dumps(self.sc))
        sc_copy["content_hash"] = "sha256:" + "0" * 64
        content = json.dumps(sc_copy, sort_keys=True, separators=(",", ":"))
        expected = "sha256:" + hashlib.sha256(
            content.encode("utf-8")).hexdigest()

        if reported == expected:
            self._pass(cat, "hash_recomputed",
                       "SHA-256 matches: %s" % reported[:30])
        else:
            self._fail(cat, "hash_recomputed",
                       "Mismatch: reported %s != computed %s" % (
                           reported[:30], expected[:30]))

    # --- Source verification (requires original artifacts) ---

    def _verify_source_accuracy(self):
        cat = "source_accuracy"
        subs = self.sc.get("subsystem_grades", {})

        bt_src = self.sources.get("backtest", {})
        bt_acc = _safe_get(bt_src, "strategies", "follow_all", "metrics", "accuracy")
        sc_acc = _safe_get(subs, "backtest", "key_metrics", "accuracy")
        if bt_acc is not None and sc_acc is not None:
            if abs(bt_acc - sc_acc) < 0.000001:
                self._pass(cat, "backtest_accuracy_from_source",
                           "%.6f matches" % bt_acc)
            else:
                self._fail(cat, "backtest_accuracy_from_source",
                           "Source %.6f != scorecard %s" % (bt_acc, sc_acc))

        tu_src = self.sources.get("tuner", {})
        tu_acc = _safe_get(tu_src, "current_performance", "overall", "accuracy")
        if tu_acc is not None and bt_acc is not None:
            if abs(tu_acc - bt_acc) < 0.000001:
                self._pass(cat, "tuner_backtest_accuracy_match",
                           "Both %.6f" % tu_acc)
            else:
                self._fail(cat, "tuner_backtest_accuracy_match",
                           "Tuner %.6f != backtest %.6f" % (tu_acc, bt_acc))

        hm_src = self.sources.get("health_monitor", {})
        hm_acc = _safe_get(hm_src, "dimensions", "proof_quality",
                          "details", "accuracy")
        sc_hm_acc = _safe_get(subs, "health_monitor", "key_metrics", "proof_accuracy")
        if hm_acc is not None and sc_hm_acc is not None:
            if abs(hm_acc - sc_hm_acc) < 0.000001:
                self._pass(cat, "health_accuracy_from_source",
                           "%.6f matches" % hm_acc)
            else:
                self._fail(cat, "health_accuracy_from_source",
                           "Source %.6f != scorecard %s" % (hm_acc, sc_hm_acc))

    def _verify_source_karma(self):
        cat = "source_karma"
        subs = self.sc.get("subsystem_grades", {})

        bt_src = self.sources.get("backtest", {})
        bt_karma = _safe_get(bt_src, "strategies", "follow_all", "metrics", "karma")
        sc_karma = _safe_get(subs, "backtest", "key_metrics", "karma")
        if bt_karma is not None and sc_karma is not None:
            if abs(bt_karma - sc_karma) < 0.000001:
                self._pass(cat, "backtest_karma_from_source", "%.6f" % bt_karma)
            else:
                self._fail(cat, "backtest_karma_from_source",
                           "%.6f != %s" % (bt_karma, sc_karma))

        tu_src = self.sources.get("tuner", {})
        tu_karma = _safe_get(tu_src, "current_performance", "overall", "karma")
        if tu_karma is not None and bt_karma is not None:
            if abs(tu_karma - bt_karma) < 0.000001:
                self._pass(cat, "tuner_backtest_karma_match", "Both %.6f" % tu_karma)
            else:
                self._fail(cat, "tuner_backtest_karma_match",
                           "%.6f != %.6f" % (tu_karma, bt_karma))

    def _verify_source_verdicts(self):
        cat = "source_verdicts"
        subs = self.sc.get("subsystem_grades", {})

        bt_src = self.sources.get("backtest", {})
        bt_decision = _safe_get(bt_src, "verdict", "decision")
        sc_decision = _safe_get(subs, "backtest", "tool_verdict")
        if bt_decision and sc_decision:
            if bt_decision == sc_decision:
                self._pass(cat, "backtest_verdict_from_source", bt_decision)
            else:
                self._fail(cat, "backtest_verdict_from_source",
                           "Source %s != scorecard %s" % (bt_decision, sc_decision))

        tu_src = self.sources.get("tuner", {})
        tu_rec = _safe_get(tu_src, "verdict", "recommendation")
        sc_rec = _safe_get(subs, "tuner", "tool_verdict")
        if tu_rec and sc_rec:
            if tu_rec == sc_rec:
                self._pass(cat, "tuner_verdict_from_source", tu_rec)
            else:
                self._fail(cat, "tuner_verdict_from_source",
                           "Source %s != scorecard %s" % (tu_rec, sc_rec))

        at_src = self.sources.get("acceptance_test", {})
        at_rec = _safe_get(at_src, "verdict", "recommendation")
        sc_at_rec = _safe_get(subs, "acceptance_test", "tool_verdict")
        if at_rec and sc_at_rec:
            if at_rec == sc_at_rec:
                self._pass(cat, "acceptance_verdict_from_source", at_rec)
            else:
                self._fail(cat, "acceptance_verdict_from_source",
                           "Source %s != scorecard %s" % (at_rec, sc_at_rec))

        hm_src = self.sources.get("health_monitor", {})
        hm_grade = _safe_get(hm_src, "composite", "grade")
        sc_hm_verdict = _safe_get(subs, "health_monitor", "tool_verdict")
        if hm_grade and sc_hm_verdict:
            if hm_grade == sc_hm_verdict:
                self._pass(cat, "health_verdict_from_source", hm_grade)
            else:
                self._fail(cat, "health_verdict_from_source",
                           "Source %s != scorecard %s" % (hm_grade, sc_hm_verdict))

    def _verify_cross_consistency_recompute(self):
        cat = "cross_recompute"
        checks = self.sc.get("consistency_checks", [])
        check_map = {c["check_id"]: c for c in checks if "check_id" in c}

        bt_src = self.sources.get("backtest", {})
        tu_src = self.sources.get("tuner", {})
        hm_src = self.sources.get("health_monitor", {})

        bt_acc = _safe_get(bt_src, "strategies", "follow_all", "metrics", "accuracy")
        tu_acc = _safe_get(tu_src, "current_performance", "overall", "accuracy")
        hm_acc = _safe_get(hm_src, "dimensions", "proof_quality", "details", "accuracy")

        acc_check = check_map.get("ACCURACY_CONSISTENCY", {})
        if bt_acc is not None and tu_acc is not None and hm_acc is not None:
            vals = [bt_acc, tu_acc, hm_acc]
            real_delta = round(max(vals) - min(vals), 6)
            reported_delta = acc_check.get("max_delta")
            if reported_delta is not None and abs(real_delta - reported_delta) < 0.001:
                self._pass(cat, "accuracy_delta_from_sources",
                           "%.6f matches" % real_delta)
            else:
                self._fail(cat, "accuracy_delta_from_sources",
                           "From sources: %.6f, reported: %s" % (
                               real_delta, reported_delta))

        bt_karma = _safe_get(bt_src, "strategies", "follow_all", "metrics", "karma")
        tu_karma = _safe_get(tu_src, "current_performance", "overall", "karma")
        karma_check = check_map.get("KARMA_CONSISTENCY", {})
        if bt_karma is not None and tu_karma is not None:
            real_delta = round(abs(bt_karma - tu_karma), 6)
            reported = karma_check.get("max_delta")
            if reported is not None and abs(real_delta - reported) < 0.000001:
                self._pass(cat, "karma_delta_from_sources")
            else:
                self._fail(cat, "karma_delta_from_sources",
                           "From sources: %.6f, reported: %s" % (
                               real_delta, reported))


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Verify a Consumer Integration Scorecard."
    )
    parser.add_argument("scorecard", help="Path to integration_scorecard.json")
    parser.add_argument("--backtest", help="Path to source backtest_report.json")
    parser.add_argument("--tuner", help="Path to source tuning_report.json")
    parser.add_argument("--forensics", help="Path to source forensic_report.json")
    parser.add_argument("--health", help="Path to source health_report.json")
    parser.add_argument("--acceptance", help="Path to source acceptance_report.json")
    parser.add_argument("--json", action="store_true", help="Output results as JSON")

    args = parser.parse_args()

    with open(args.scorecard) as f:
        scorecard = json.load(f)

    sources = {}
    source_paths = {
        "backtest": args.backtest,
        "tuner": args.tuner,
        "forensics": args.forensics,
        "health_monitor": args.health,
        "acceptance_test": args.acceptance,
    }
    for name, path in source_paths.items():
        if path:
            with open(path) as f:
                sources[name] = json.load(f)

    verifier = ScorecardVerifier(scorecard, sources)
    results = verifier.verify_all()

    passed = sum(1 for r in results if r["passed"])
    failed = sum(1 for r in results if not r["passed"])
    total = len(results)

    if args.json:
        output = {
            "total_checks": total,
            "passed": passed,
            "failed": failed,
            "pass_rate": round(passed / total * 100, 1) if total > 0 else 0,
            "results": results,
        }
        print(json.dumps(output, indent=2))
    else:
        categories = {}
        for r in results:
            cat = r["category"]
            if cat not in categories:
                categories[cat] = {"passed": 0, "failed": 0, "failures": []}
            if r["passed"]:
                categories[cat]["passed"] += 1
            else:
                categories[cat]["failed"] += 1
                categories[cat]["failures"].append(r)

        print("Integration Scorecard Verification")
        print("=" * 50)

        for cat, counts in sorted(categories.items()):
            status = "PASS" if counts["failed"] == 0 else "FAIL"
            print("  [%s] %-30s %d/%d" % (
                status, cat,
                counts["passed"],
                counts["passed"] + counts["failed"]))
            for f in counts["failures"]:
                print("        FAIL: %s — %s" % (f["check"], f["detail"]))

        print("-" * 50)
        print("Total: %d checks, %d passed, %d failed (%.1f%%)" % (
            total, passed, failed, passed / total * 100 if total > 0 else 0))

        if failed == 0:
            print("RESULT: ALL CHECKS PASSED")
        else:
            print("RESULT: %d FAILURES DETECTED" % failed)

    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
