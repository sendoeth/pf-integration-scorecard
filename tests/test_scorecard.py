#!/usr/bin/env python3
"""Tests for Consumer Integration Scorecard generator and verifier."""

import json
import os
import sys
import unittest
import hashlib
import copy

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from score_integration import (
    _score_to_grade, _safe_get, _round,
    BacktestExtractor, TunerExtractor, ForensicsExtractor,
    HealthExtractor, AcceptanceExtractor, ConsistencyChecker,
    ScorecardGenerator, SUBSYSTEM_WEIGHTS, GRADE_THRESHOLDS,
    DEFAULT_SOURCE_URLS,
)
from verify_scorecard import ScorecardVerifier


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

def _make_backtest():
    return {
        "backtest_version": "1.0.0",
        "meta": {
            "report_id": "test-bt-001",
            "generated_at": "2026-04-12T13:10:02.835Z",
            "generator_version": "1.0.0",
            "content_hash": "abc123",
        },
        "strategies": {
            "follow_all": {
                "metrics": {
                    "accuracy": 0.520862,
                    "brier_score": 0.248519,
                    "karma": 0.001481,
                    "hit_count": 4519,
                    "miss_count": 4157,
                    "total": 8676,
                    "mean_confidence": 0.529,
                },
                "per_symbol": {
                    "BTC": {"accuracy": 0.558579, "brier_score": 0.245825},
                    "ETH": {"accuracy": 0.541052, "brier_score": 0.248538},
                    "LINK": {"accuracy": 0.512431, "brier_score": 0.249407},
                    "SOL": {"accuracy": 0.471402, "brier_score": 0.250304},
                },
            },
            "high_confidence": {
                "metrics": {
                    "accuracy": 0.560389,
                    "brier_score": 0.2466,
                    "karma": 0.003409,
                    "hit_count": 200,
                    "miss_count": 157,
                    "total": 357,
                },
            },
        },
        "verdict": {
            "decision": "ADOPT",
            "confidence": 0.5604,
            "caveats": ["SOL is anti-signal"],
        },
    }


def _make_tuner():
    return {
        "tuner_version": "1.0.0",
        "meta": {
            "report_id": "CT-test-001",
            "generated_at": "2026-04-15T08:29:29.000Z",
            "generator_version": "1.0.0",
        },
        "current_performance": {
            "overall": {
                "accuracy": 0.520862,
                "brier_score": 0.248519,
                "karma": 0.001481,
                "hit_count": 4519,
                "miss_count": 4157,
                "total": 8676,
                "mean_confidence": 0.529018,
            },
        },
        "symbol_advisor": {
            "symbols": [
                {"symbol": "BTC", "accuracy": 0.558579, "z_score": 5.455,
                 "p_value": 0.0, "action": "KEEP"},
                {"symbol": "ETH", "accuracy": 0.541052, "z_score": 3.823,
                 "p_value": 0.000132, "action": "KEEP"},
                {"symbol": "LINK", "accuracy": 0.512431, "z_score": 1.159,
                 "p_value": 0.246586, "action": "KEEP"},
                {"symbol": "SOL", "accuracy": 0.471402, "z_score": -2.663,
                 "p_value": 0.007742, "action": "INVERT"},
            ],
        },
        "verdict": {
            "recommendation": "TUNE",
            "confidence": 0.9,
            "grade": "A",
            "current_karma": 0.001481,
            "projected_karma": 0.003552,
            "improvement_pct": 139.83,
        },
    }


def _make_forensics():
    return {
        "schema_version": "1.0.0",
        "report_meta": {
            "generated_at": "2026-04-15T09:49:40Z",
            "generator_version": "1.0.0",
            "total_signals_traced": 100,
            "total_with_fate_change": 51,
        },
        "routing_policy_snapshot": {
            "gates": {
                "regime_gate": {"enabled": False},
                "duration_gate": {"enabled": True, "threshold": 15},
                "confidence_gate": {"enabled": True, "threshold": 0.3},
                "weak_symbol_gate": {"enabled": True, "threshold": "MODERATE"},
            },
            "symbols": {
                "BTC": {"weak_symbol_policy": "NONE", "accuracy": 0.5586},
                "ETH": {"weak_symbol_policy": "NONE", "accuracy": 0.5466},
                "SOL": {"weak_symbol_policy": "INVERT",
                        "weakness_score": 0.6979,
                        "inversion_p_value": 0.0001,
                        "weakness_severity": "SEVERE",
                        "inversion_justified": True,
                        "accuracy": 0.4714},
                "LINK": {"weak_symbol_policy": "NONE", "accuracy": 0.5231},
            },
        },
        "aggregate_forensics": {
            "total_signals": 100,
            "overall_pass_rate": 0.49,
            "per_gate_failure_rates": {
                "duration_gate": {"gate_name": "duration_gate",
                                  "failures": 33, "total": 100, "rate": 0.33},
                "confidence_gate": {"gate_name": "confidence_gate",
                                    "failures": 1, "total": 100, "rate": 0.01},
                "weak_symbol_gate": {"gate_name": "weak_symbol_gate",
                                     "failures": 26, "total": 100, "rate": 0.26},
            },
        },
        "fate_changing_summary": {
            "total_fate_changes": 51,
            "fate_change_rate": 0.51,
            "by_gate": {
                "gate duration_gate": {"count": 33, "fraction": 0.647059,
                                       "result_action": "WITHHOLD"},
                "gate weak_symbol_gate": {"count": 18, "fraction": 0.352941,
                                          "result_action": "INVERT"},
            },
        },
        "chi_squared_independence": {
            "statistic": 39.123,
            "p_value": 1e-06,
            "independent": False,
            "cramers_v": 0.571,
        },
    }


def _make_health():
    return {
        "monitor_version": "1.0.0",
        "meta": {
            "report_id": "HM-test-001",
            "generated_at": "2026-04-10T12:05:24.586Z",
            "generator_version": "1.0.0",
        },
        "dimensions": {
            "signal_liveness": {"score": 0.900882, "grade": "A"},
            "artifact_freshness": {
                "score": 0.558419, "grade": "C",
                "details": {"mean_age_hours": 155.11},
            },
            "schema_conformance": {"score": 1.0, "grade": "A"},
            "proof_quality": {
                "score": 0.308327, "grade": "D",
                "details": {
                    "accuracy": 0.514568,
                    "brier_score": 0.248102,
                    "reputation_score": 0.5556,
                    "reputation_grade": "C",
                    "proof_surface_age_hours": 361.29,
                    "proof_surface_freshness": "EXPIRED",
                    "total_resolved": 2128,
                },
            },
            "error_budget": {"score": 1.0, "grade": "A"},
            "consumption_evidence": {"score": 0.677758, "grade": "B"},
        },
        "composite": {
            "score": 0.722312,
            "grade": "B",
            "hard_gates": [
                {"gate_id": "SIGNAL_DEAD", "passed": True,
                 "detail": "Last signal 1h ago"},
                {"gate_id": "PROOF_EXPIRED", "passed": True,
                 "detail": "Proof surface 361h old"},
                {"gate_id": "ERROR_RATE_CRITICAL", "passed": True,
                 "detail": "Error rate: 0.0%"},
            ],
        },
    }


def _make_acceptance():
    return {
        "test_version": "1.0.0",
        "meta": {
            "report_id": "AT-test-001",
            "generated_at": "2026-04-10T14:13:18.666Z",
            "generator_version": "1.0.0",
        },
        "checks": {
            "connectivity": {"score": 1.0},
            "schema_compliance": {"score": 1.0},
            "freshness": {"score": 0.6667},
            "cadence": {"score": 0.75},
            "resolution_dry_run": {"score": 1.0},
            "trust_precheck": {"score": 1.0},
            "monitoring_wiring": {"score": 1.0},
        },
        "verdict": {
            "recommendation": "READY",
            "confidence": 0.7143,
            "composite_score": 0.855003,
            "grade": "A",
            "checks_passed": 5,
            "checks_total": 7,
            "hard_gate_failures": [],
        },
    }


def _write_fixtures(tmpdir):
    """Write all fixtures to temp files and return paths."""
    fixtures = {
        "backtest": _make_backtest(),
        "tuner": _make_tuner(),
        "forensics": _make_forensics(),
        "health": _make_health(),
        "acceptance": _make_acceptance(),
    }
    paths = {}
    for name, data in fixtures.items():
        path = os.path.join(tmpdir, "%s.json" % name)
        with open(path, "w") as f:
            json.dump(data, f)
        paths[name] = path
    return paths


# ---------------------------------------------------------------------------
# Test classes
# ---------------------------------------------------------------------------

class TestScoreToGrade(unittest.TestCase):
    def test_grade_a(self):
        self.assertEqual(_score_to_grade(0.95), "A")
        self.assertEqual(_score_to_grade(0.85), "A")

    def test_grade_b(self):
        self.assertEqual(_score_to_grade(0.84), "B")
        self.assertEqual(_score_to_grade(0.70), "B")

    def test_grade_c(self):
        self.assertEqual(_score_to_grade(0.69), "C")
        self.assertEqual(_score_to_grade(0.55), "C")

    def test_grade_d(self):
        self.assertEqual(_score_to_grade(0.54), "D")
        self.assertEqual(_score_to_grade(0.40), "D")

    def test_grade_f(self):
        self.assertEqual(_score_to_grade(0.39), "F")
        self.assertEqual(_score_to_grade(0.0), "F")

    def test_boundary_values(self):
        self.assertEqual(_score_to_grade(1.0), "A")
        self.assertEqual(_score_to_grade(0.850), "A")
        self.assertEqual(_score_to_grade(0.849), "B")


class TestSafeGet(unittest.TestCase):
    def test_nested(self):
        d = {"a": {"b": {"c": 42}}}
        self.assertEqual(_safe_get(d, "a", "b", "c"), 42)

    def test_missing(self):
        d = {"a": {"b": 1}}
        self.assertIsNone(_safe_get(d, "a", "x"))

    def test_default(self):
        d = {"a": 1}
        self.assertEqual(_safe_get(d, "x", default=99), 99)

    def test_none_value(self):
        d = {"a": None}
        self.assertEqual(_safe_get(d, "a", "b", default="fallback"), "fallback")

    def test_non_dict(self):
        self.assertIsNone(_safe_get("string", "key"))


class TestRound(unittest.TestCase):
    def test_normal(self):
        self.assertEqual(_round(0.123456789, 6), 0.123457)

    def test_none(self):
        self.assertIsNone(_round(None))

    def test_int(self):
        self.assertEqual(_round(1, 2), 1.0)


class TestBacktestExtractor(unittest.TestCase):
    def setUp(self):
        self.data = _make_backtest()
        self.ext = BacktestExtractor.extract(self.data)

    def test_extract_decision(self):
        self.assertEqual(self.ext["decision"], "ADOPT")

    def test_extract_accuracy(self):
        self.assertAlmostEqual(self.ext["accuracy"], 0.520862, places=5)

    def test_extract_brier(self):
        self.assertAlmostEqual(self.ext["brier_score"], 0.248519, places=5)

    def test_extract_karma(self):
        self.assertAlmostEqual(self.ext["karma"], 0.001481, places=5)

    def test_extract_total(self):
        self.assertEqual(self.ext["total_signals"], 8676)

    def test_extract_best_strategy(self):
        self.assertAlmostEqual(self.ext["best_strategy_accuracy"], 0.560389, places=5)

    def test_extract_per_symbol(self):
        ps = self.ext["per_symbol"]
        self.assertIn("BTC", ps)
        self.assertAlmostEqual(ps["SOL"]["accuracy"], 0.471402, places=5)

    def test_grade_positive_karma(self):
        score = BacktestExtractor.grade(self.ext)
        self.assertGreater(score, 0.4)
        self.assertLessEqual(score, 1.0)

    def test_grade_high_accuracy(self):
        ext = dict(self.ext, accuracy=0.60, best_strategy_accuracy=0.60,
                   karma=0.01, total_signals=10000)
        score = BacktestExtractor.grade(ext)
        self.assertGreater(score, 0.8)

    def test_grade_low_accuracy(self):
        ext = dict(self.ext, accuracy=0.48, best_strategy_accuracy=0.48,
                   karma=-0.01, total_signals=100)
        score = BacktestExtractor.grade(ext)
        self.assertLess(score, 0.4)

    def test_empty_data(self):
        ext = BacktestExtractor.extract({})
        self.assertIsNone(ext["decision"])
        self.assertIsNone(ext["accuracy"])


class TestTunerExtractor(unittest.TestCase):
    def setUp(self):
        self.data = _make_tuner()
        self.ext = TunerExtractor.extract(self.data)

    def test_extract_recommendation(self):
        self.assertEqual(self.ext["recommendation"], "TUNE")

    def test_extract_improvement(self):
        self.assertAlmostEqual(self.ext["improvement_pct"], 139.83, places=1)

    def test_extract_sol_invert(self):
        sol = [s for s in self.ext["symbol_advisors"] if s["symbol"] == "SOL"][0]
        self.assertEqual(sol["action"], "INVERT")

    def test_grade(self):
        score = TunerExtractor.grade(self.ext)
        self.assertGreater(score, 0.7)

    def test_grade_no_improvement(self):
        ext = dict(self.ext, improvement_pct=5, confidence=0.3,
                   symbol_advisors=[])
        score = TunerExtractor.grade(ext)
        self.assertLess(score, 0.5)

    def test_empty_data(self):
        ext = TunerExtractor.extract({})
        self.assertIsNone(ext["recommendation"])


class TestForensicsExtractor(unittest.TestCase):
    def setUp(self):
        self.data = _make_forensics()
        self.ext = ForensicsExtractor.extract(self.data)

    def test_extract_total(self):
        self.assertEqual(self.ext["total_signals"], 100)

    def test_extract_fate_changes(self):
        self.assertEqual(self.ext["total_fate_changes"], 51)

    def test_extract_pass_rate(self):
        self.assertAlmostEqual(self.ext["overall_pass_rate"], 0.49, places=2)

    def test_extract_chi_squared(self):
        self.assertAlmostEqual(self.ext["chi_squared"], 39.123, places=2)

    def test_extract_sol_policy(self):
        self.assertEqual(self.ext["sol_weak_symbol_policy"], "INVERT")

    def test_grade(self):
        score = ForensicsExtractor.grade(self.ext)
        self.assertGreater(score, 0.7)

    def test_empty_data(self):
        ext = ForensicsExtractor.extract({})
        self.assertIsNone(ext["total_signals"])


class TestHealthExtractor(unittest.TestCase):
    def setUp(self):
        self.data = _make_health()
        self.ext = HealthExtractor.extract(self.data)

    def test_extract_composite(self):
        self.assertAlmostEqual(self.ext["composite_score"], 0.722312, places=5)

    def test_extract_grade(self):
        self.assertEqual(self.ext["composite_grade"], "B")

    def test_extract_proof_accuracy(self):
        self.assertAlmostEqual(self.ext["proof_accuracy"], 0.514568, places=5)

    def test_extract_freshness(self):
        self.assertEqual(self.ext["proof_freshness"], "EXPIRED")

    def test_hard_gates_all_passed(self):
        self.assertTrue(self.ext["all_hard_gates_passed"])

    def test_grade_passthrough(self):
        score = HealthExtractor.grade(self.ext)
        self.assertAlmostEqual(score, 0.722312, places=5)

    def test_hard_gate_failure(self):
        data = copy.deepcopy(self.data)
        data["composite"]["hard_gates"][0]["passed"] = False
        ext = HealthExtractor.extract(data)
        self.assertFalse(ext["all_hard_gates_passed"])


class TestAcceptanceExtractor(unittest.TestCase):
    def setUp(self):
        self.data = _make_acceptance()
        self.ext = AcceptanceExtractor.extract(self.data)

    def test_extract_recommendation(self):
        self.assertEqual(self.ext["recommendation"], "READY")

    def test_extract_composite(self):
        self.assertAlmostEqual(self.ext["composite_score"], 0.855003, places=5)

    def test_extract_checks_passed(self):
        self.assertEqual(self.ext["checks_passed"], 5)

    def test_extract_freshness_score(self):
        self.assertAlmostEqual(self.ext["freshness_score"], 0.6667, places=3)

    def test_grade_passthrough(self):
        score = AcceptanceExtractor.grade(self.ext)
        self.assertAlmostEqual(score, 0.855003, places=5)


class TestAccuracyConsistency(unittest.TestCase):
    def test_consistent(self):
        bt = {"accuracy": 0.520862}
        tu = {"accuracy": 0.520862}
        hm = {"proof_accuracy": 0.514568}
        result = ConsistencyChecker.check_accuracy_consistency(bt, tu, hm)
        self.assertEqual(result["outcome"], "CONSISTENT")

    def test_conflict(self):
        bt = {"accuracy": 0.520862}
        tu = {"accuracy": 0.490000}
        hm = {"proof_accuracy": 0.514568}
        result = ConsistencyChecker.check_accuracy_consistency(bt, tu, hm)
        self.assertEqual(result["outcome"], "CONFLICT")

    def test_partial(self):
        bt = {"accuracy": 0.520862}
        tu = {"accuracy": 0.520862}
        hm = {"proof_accuracy": 0.480000}
        result = ConsistencyChecker.check_accuracy_consistency(bt, tu, hm)
        self.assertEqual(result["outcome"], "PARTIAL")

    def test_insufficient_data(self):
        bt = {"accuracy": 0.52}
        tu = {}
        hm = {}
        result = ConsistencyChecker.check_accuracy_consistency(bt, tu, hm)
        self.assertEqual(result["outcome"], "SKIPPED")


class TestBrierConsistency(unittest.TestCase):
    def test_consistent(self):
        bt = {"brier_score": 0.248519}
        tu = {"brier_score": 0.248519}
        hm = {"proof_brier": 0.248102}
        result = ConsistencyChecker.check_brier_consistency(bt, tu, hm)
        self.assertIn(result["outcome"], ["CONSISTENT", "PARTIAL"])

    def test_divergent(self):
        bt = {"brier_score": 0.248519}
        tu = {"brier_score": 0.248519}
        hm = {"proof_brier": 0.260000}
        result = ConsistencyChecker.check_brier_consistency(bt, tu, hm)
        self.assertEqual(result["outcome"], "PARTIAL")


class TestKarmaConsistency(unittest.TestCase):
    def test_exact_match(self):
        bt = {"karma": 0.001481}
        tu = {"karma": 0.001481}
        result = ConsistencyChecker.check_karma_consistency(bt, tu)
        self.assertEqual(result["outcome"], "CONSISTENT")

    def test_mismatch(self):
        bt = {"karma": 0.001481}
        tu = {"karma": 0.005000}
        result = ConsistencyChecker.check_karma_consistency(bt, tu)
        self.assertEqual(result["outcome"], "CONFLICT")

    def test_skipped(self):
        result = ConsistencyChecker.check_karma_consistency({}, {})
        self.assertEqual(result["outcome"], "SKIPPED")


class TestVerdictAlignment(unittest.TestCase):
    def test_all_positive(self):
        bt = {"decision": "ADOPT"}
        tu = {"recommendation": "TUNE"}
        hm = {"composite_grade": "B"}
        at = {"recommendation": "READY"}
        result = ConsistencyChecker.check_verdict_alignment(bt, tu, hm, at)
        self.assertEqual(result["outcome"], "CONSISTENT")

    def test_mixed(self):
        bt = {"decision": "ADOPT"}
        tu = {"recommendation": "TUNE"}
        hm = {"composite_grade": "F"}
        at = {"recommendation": "READY"}
        result = ConsistencyChecker.check_verdict_alignment(bt, tu, hm, at)
        self.assertEqual(result["outcome"], "CONFLICT")

    def test_all_negative(self):
        bt = {"decision": "REJECT"}
        tu = {"recommendation": "REJECT"}
        hm = {"composite_grade": "F"}
        at = {"recommendation": "NOT_READY"}
        result = ConsistencyChecker.check_verdict_alignment(bt, tu, hm, at)
        self.assertEqual(result["outcome"], "CONSISTENT")


class TestSolPolicyAlignment(unittest.TestCase):
    def test_both_invert(self):
        tu = {"symbol_advisors": [{"symbol": "SOL", "action": "INVERT"}]}
        fo = {"sol_weak_symbol_policy": "INVERT"}
        result = ConsistencyChecker.check_sol_policy_alignment(tu, fo)
        self.assertEqual(result["outcome"], "CONSISTENT")

    def test_conflict(self):
        tu = {"symbol_advisors": [{"symbol": "SOL", "action": "KEEP"}]}
        fo = {"sol_weak_symbol_policy": "INVERT"}
        result = ConsistencyChecker.check_sol_policy_alignment(tu, fo)
        self.assertEqual(result["outcome"], "CONFLICT")

    def test_missing_data(self):
        tu = {"symbol_advisors": []}
        fo = {"sol_weak_symbol_policy": None}
        result = ConsistencyChecker.check_sol_policy_alignment(tu, fo)
        self.assertEqual(result["outcome"], "SKIPPED")


class TestFreshnessAlignment(unittest.TestCase):
    def test_consistent(self):
        hm = {"dimension_scores": {"artifact_freshness": {"score": 0.558}}}
        at = {"freshness_score": 0.667}
        result = ConsistencyChecker.check_proof_freshness_alignment(hm, at)
        self.assertEqual(result["outcome"], "CONSISTENT")

    def test_divergent(self):
        hm = {"dimension_scores": {"artifact_freshness": {"score": 0.2}}}
        at = {"freshness_score": 0.9}
        result = ConsistencyChecker.check_proof_freshness_alignment(hm, at)
        self.assertEqual(result["outcome"], "PARTIAL")


class TestImprovementValidation(unittest.TestCase):
    def test_consistent(self):
        bt = {"best_strategy_karma": 0.003409}
        tu = {"projected_karma": 0.003552}
        result = ConsistencyChecker.check_tuner_improvement_validation(bt, tu)
        self.assertEqual(result["outcome"], "CONSISTENT")

    def test_large_divergence(self):
        bt = {"best_strategy_karma": 0.003409}
        tu = {"projected_karma": 0.020000}
        result = ConsistencyChecker.check_tuner_improvement_validation(bt, tu)
        self.assertIn(result["outcome"], ["PARTIAL", "CONFLICT"])


class TestGradeGap(unittest.TestCase):
    def test_within_one(self):
        hm = {"composite_grade": "B"}
        at = {"grade": "A"}
        result = ConsistencyChecker.check_health_acceptance_grade_gap(hm, at)
        self.assertEqual(result["outcome"], "CONSISTENT")

    def test_gap_two(self):
        hm = {"composite_grade": "D"}
        at = {"grade": "A"}
        result = ConsistencyChecker.check_health_acceptance_grade_gap(hm, at)
        self.assertEqual(result["outcome"], "CONFLICT")

    def test_same_grade(self):
        hm = {"composite_grade": "B"}
        at = {"grade": "B"}
        result = ConsistencyChecker.check_health_acceptance_grade_gap(hm, at)
        self.assertEqual(result["outcome"], "CONSISTENT")


class TestScorecardGenerator(unittest.TestCase):
    def setUp(self):
        self.tmpdir = "/tmp/test_scorecard_%d" % os.getpid()
        os.makedirs(self.tmpdir, exist_ok=True)
        self.paths = _write_fixtures(self.tmpdir)
        self.gen = ScorecardGenerator(
            backtest_path=self.paths["backtest"],
            tuner_path=self.paths["tuner"],
            forensics_path=self.paths["forensics"],
            health_path=self.paths["health"],
            acceptance_path=self.paths["acceptance"],
        )

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_generate_succeeds(self):
        sc = self.gen.generate()
        self.assertIn("schema_version", sc)
        self.assertEqual(sc["schema_version"], "1.0.0")

    def test_has_all_subsystems(self):
        sc = self.gen.generate()
        for name in ["backtest", "tuner", "forensics",
                      "health_monitor", "acceptance_test"]:
            self.assertIn(name, sc["subsystem_grades"])

    def test_has_consistency_checks(self):
        sc = self.gen.generate()
        self.assertGreaterEqual(len(sc["consistency_checks"]), 4)

    def test_has_verdict(self):
        sc = self.gen.generate()
        v = sc["overall_verdict"]
        self.assertIn(v["readiness"], ["READY", "READY_WITH_CAVEATS", "NOT_READY"])

    def test_has_content_hash(self):
        sc = self.gen.generate()
        self.assertTrue(sc["content_hash"].startswith("sha256:"))
        self.assertEqual(len(sc["content_hash"]), 71)

    def test_content_hash_valid(self):
        sc = self.gen.generate()
        sc_copy = json.loads(json.dumps(sc))
        sc_copy["content_hash"] = "sha256:" + "0" * 64
        content = json.dumps(sc_copy, sort_keys=True, separators=(",", ":"))
        expected = "sha256:" + hashlib.sha256(content.encode()).hexdigest()
        self.assertEqual(sc["content_hash"], expected)

    def test_composite_score_range(self):
        sc = self.gen.generate()
        comp = sc["overall_verdict"]["composite_score"]
        self.assertGreaterEqual(comp, 0)
        self.assertLessEqual(comp, 1)

    def test_subsystem_weights_sum(self):
        total = sum(SUBSYSTEM_WEIGHTS.values())
        self.assertAlmostEqual(total, 1.0, places=5)

    def test_artifact_sources(self):
        sc = self.gen.generate()
        for name in ["backtest", "tuner", "forensics",
                      "health_monitor", "acceptance_test"]:
            self.assertIn(name, sc["artifact_sources"])
            src = sc["artifact_sources"][name]
            self.assertIn("source_url", src)
            self.assertIn("local_path", src)

    def test_limitations_present(self):
        sc = self.gen.generate()
        self.assertGreater(len(sc.get("limitations", [])), 0)


class TestScorecardVerifier(unittest.TestCase):
    def setUp(self):
        self.tmpdir = "/tmp/test_verifier_%d" % os.getpid()
        os.makedirs(self.tmpdir, exist_ok=True)
        self.paths = _write_fixtures(self.tmpdir)
        gen = ScorecardGenerator(
            backtest_path=self.paths["backtest"],
            tuner_path=self.paths["tuner"],
            forensics_path=self.paths["forensics"],
            health_path=self.paths["health"],
            acceptance_path=self.paths["acceptance"],
        )
        self.sc = gen.generate()

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_all_pass_no_sources(self):
        v = ScorecardVerifier(self.sc)
        results = v.verify_all()
        failures = [r for r in results if not r["passed"]]
        self.assertEqual(len(failures), 0,
                         "Failures: %s" % str([(r["category"], r["check"], r["detail"])
                                                for r in failures]))

    def test_all_pass_with_sources(self):
        sources = {}
        for name, path in self.paths.items():
            key = name if name != "health" else "health_monitor"
            key = key if key != "acceptance" else "acceptance_test"
            with open(path) as f:
                sources[key] = json.load(f)
        v = ScorecardVerifier(self.sc, sources)
        results = v.verify_all()
        failures = [r for r in results if not r["passed"]]
        self.assertEqual(len(failures), 0,
                         "Failures: %s" % str([(r["category"], r["check"], r["detail"])
                                                for r in failures]))

    def test_detects_wrong_version(self):
        sc = json.loads(json.dumps(self.sc))
        sc["schema_version"] = "2.0.0"
        v = ScorecardVerifier(sc)
        results = v.verify_all()
        version_fails = [r for r in results
                        if r["category"] == "version" and not r["passed"]]
        self.assertGreater(len(version_fails), 0)

    def test_detects_wrong_hash(self):
        sc = json.loads(json.dumps(self.sc))
        sc["content_hash"] = "sha256:" + "a" * 64
        v = ScorecardVerifier(sc)
        results = v.verify_all()
        hash_fails = [r for r in results
                     if r["category"] == "content_hash" and not r["passed"]]
        self.assertGreater(len(hash_fails), 0)

    def test_detects_missing_subsystem(self):
        sc = json.loads(json.dumps(self.sc))
        del sc["subsystem_grades"]["backtest"]
        v = ScorecardVerifier(sc)
        results = v.verify_all()
        fails = [r for r in results
                if r["category"] == "subsystem_structure" and not r["passed"]]
        self.assertGreater(len(fails), 0)

    def test_detects_wrong_grade(self):
        sc = json.loads(json.dumps(self.sc))
        sc["subsystem_grades"]["backtest"]["grade"] = "A"
        v = ScorecardVerifier(sc)
        results = v.verify_all()
        grade_fails = [r for r in results
                      if "grade_matches_score" in r.get("check", "")
                      and not r["passed"]]
        self.assertGreater(len(grade_fails), 0)

    def test_detects_wrong_composite(self):
        sc = json.loads(json.dumps(self.sc))
        sc["overall_verdict"]["composite_score"] = 0.999
        v = ScorecardVerifier(sc)
        results = v.verify_all()
        comp_fails = [r for r in results
                     if r["category"] == "verdict_composite" and not r["passed"]]
        self.assertGreater(len(comp_fails), 0)

    def test_check_count_minimum(self):
        v = ScorecardVerifier(self.sc)
        results = v.verify_all()
        self.assertGreaterEqual(len(results), 100)


class TestVerdictLogic(unittest.TestCase):
    def setUp(self):
        self.tmpdir = "/tmp/test_verdict_%d" % os.getpid()
        os.makedirs(self.tmpdir, exist_ok=True)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _generate_with_health_score(self, health_score, health_grade):
        health = _make_health()
        health["composite"]["score"] = health_score
        health["composite"]["grade"] = health_grade
        paths = _write_fixtures(self.tmpdir)
        with open(paths["health"], "w") as f:
            json.dump(health, f)
        gen = ScorecardGenerator(
            backtest_path=paths["backtest"],
            tuner_path=paths["tuner"],
            forensics_path=paths["forensics"],
            health_path=paths["health"],
            acceptance_path=paths["acceptance"],
        )
        return gen.generate()

    def test_ready_when_all_good(self):
        sc = self._generate_with_health_score(0.8, "B")
        self.assertEqual(sc["overall_verdict"]["readiness"], "READY")

    def test_caveats_with_d_grade(self):
        sc = self._generate_with_health_score(0.35, "F")
        self.assertEqual(sc["overall_verdict"]["readiness"], "NOT_READY")

    def test_grade_f_not_ready(self):
        sc = self._generate_with_health_score(0.2, "F")
        self.assertEqual(sc["overall_verdict"]["readiness"], "NOT_READY")
        self.assertGreater(len(sc["overall_verdict"]["caveats"]), 0)


class TestEdgeCases(unittest.TestCase):
    def test_empty_backtest(self):
        ext = BacktestExtractor.extract({})
        score = BacktestExtractor.grade(ext)
        self.assertGreaterEqual(score, 0)
        self.assertLessEqual(score, 1)

    def test_empty_tuner(self):
        ext = TunerExtractor.extract({})
        score = TunerExtractor.grade(ext)
        self.assertGreaterEqual(score, 0)
        self.assertLessEqual(score, 1)

    def test_empty_forensics(self):
        ext = ForensicsExtractor.extract({})
        score = ForensicsExtractor.grade(ext)
        self.assertGreaterEqual(score, 0)
        self.assertLessEqual(score, 1)

    def test_empty_health(self):
        ext = HealthExtractor.extract({})
        score = HealthExtractor.grade(ext)
        self.assertGreaterEqual(score, 0)
        self.assertLessEqual(score, 1)

    def test_empty_acceptance(self):
        ext = AcceptanceExtractor.extract({})
        score = AcceptanceExtractor.grade(ext)
        self.assertGreaterEqual(score, 0)
        self.assertLessEqual(score, 1)

    def test_zero_karma_division(self):
        bt = {"best_strategy_karma": 0}
        tu = {"projected_karma": 0.001}
        result = ConsistencyChecker.check_tuner_improvement_validation(bt, tu)
        self.assertIn(result["outcome"],
                      ["CONSISTENT", "CONFLICT", "PARTIAL", "SKIPPED"])

    def test_negative_accuracy(self):
        ext = {"accuracy": -0.1, "best_strategy_accuracy": -0.1,
               "karma": 0, "total_signals": 0}
        score = BacktestExtractor.grade(ext)
        self.assertGreaterEqual(score, 0)

    def test_perfect_accuracy(self):
        ext = {"accuracy": 1.0, "best_strategy_accuracy": 1.0,
               "karma": 0.5, "total_signals": 10000}
        score = BacktestExtractor.grade(ext)
        self.assertLessEqual(score, 1.0)

    def test_consistency_all_none(self):
        result = ConsistencyChecker.check_accuracy_consistency({}, {}, {})
        self.assertEqual(result["outcome"], "SKIPPED")

    def test_verdict_all_empty(self):
        result = ConsistencyChecker.check_verdict_alignment({}, {}, {}, {})
        self.assertEqual(result["outcome"], "SKIPPED")

    def test_freshness_missing(self):
        result = ConsistencyChecker.check_proof_freshness_alignment(
            {"dimension_scores": {}}, {})
        self.assertEqual(result["outcome"], "SKIPPED")

    def test_grade_gap_missing(self):
        result = ConsistencyChecker.check_health_acceptance_grade_gap({}, {})
        self.assertEqual(result["outcome"], "SKIPPED")


class TestRealData(unittest.TestCase):
    """Tests against real published artifacts (skip if not available)."""

    BACKTEST_PATH = "/home/postfiat/pf-consumer-backtest/examples/backtest_report.json"
    TUNER_PATH = "/home/postfiat/pf-consumer-tuner/examples/tuning_report.json"
    FORENSICS_PATH = "/home/postfiat/pf-signal-forensics/examples/forensic_report.json"
    HEALTH_PATH = "/home/postfiat/pf-health-monitor/examples/health_report.json"
    ACCEPTANCE_PATH = "/home/postfiat/pf-acceptance-test/examples/acceptance_report.json"

    @classmethod
    def setUpClass(cls):
        cls.available = all(
            os.path.exists(p) for p in [
                cls.BACKTEST_PATH, cls.TUNER_PATH, cls.FORENSICS_PATH,
                cls.HEALTH_PATH, cls.ACCEPTANCE_PATH,
            ]
        )
        if cls.available:
            gen = ScorecardGenerator(
                backtest_path=cls.BACKTEST_PATH,
                tuner_path=cls.TUNER_PATH,
                forensics_path=cls.FORENSICS_PATH,
                health_path=cls.HEALTH_PATH,
                acceptance_path=cls.ACCEPTANCE_PATH,
            )
            cls.sc = gen.generate()

    def test_real_scorecard_generates(self):
        if not self.available:
            self.skipTest("Real artifacts not available")
        self.assertEqual(self.sc["schema_version"], "1.0.0")

    def test_real_verdict_is_ready(self):
        if not self.available:
            self.skipTest("Real artifacts not available")
        self.assertEqual(self.sc["overall_verdict"]["readiness"], "READY")

    def test_real_composite_reasonable(self):
        if not self.available:
            self.skipTest("Real artifacts not available")
        comp = self.sc["overall_verdict"]["composite_score"]
        self.assertGreater(comp, 0.5)
        self.assertLess(comp, 1.0)

    def test_real_backtest_accuracy(self):
        if not self.available:
            self.skipTest("Real artifacts not available")
        acc = self.sc["subsystem_grades"]["backtest"]["key_metrics"]["accuracy"]
        self.assertAlmostEqual(acc, 0.520862, places=4)

    def test_real_health_grade_b(self):
        if not self.available:
            self.skipTest("Real artifacts not available")
        hm = self.sc["subsystem_grades"]["health_monitor"]
        self.assertEqual(hm["tool_verdict"], "B")

    def test_real_acceptance_ready(self):
        if not self.available:
            self.skipTest("Real artifacts not available")
        at = self.sc["subsystem_grades"]["acceptance_test"]
        self.assertEqual(at["tool_verdict"], "READY")

    def test_real_sol_invert_consistent(self):
        if not self.available:
            self.skipTest("Real artifacts not available")
        checks = self.sc["consistency_checks"]
        sol_check = [c for c in checks
                    if c["check_id"] == "SOL_POLICY_ALIGNMENT"][0]
        self.assertEqual(sol_check["outcome"], "CONSISTENT")

    def test_real_eight_checks(self):
        if not self.available:
            self.skipTest("Real artifacts not available")
        self.assertEqual(len(self.sc["consistency_checks"]), 8)

    def test_real_no_conflicts(self):
        if not self.available:
            self.skipTest("Real artifacts not available")
        conflicts = [c for c in self.sc["consistency_checks"]
                    if c["outcome"] == "CONFLICT"]
        self.assertEqual(len(conflicts), 0)

    def test_real_verifier_passes(self):
        if not self.available:
            self.skipTest("Real artifacts not available")
        sources = {}
        for name, path in [
            ("backtest", self.BACKTEST_PATH),
            ("tuner", self.TUNER_PATH),
            ("forensics", self.FORENSICS_PATH),
            ("health_monitor", self.HEALTH_PATH),
            ("acceptance_test", self.ACCEPTANCE_PATH),
        ]:
            with open(path) as f:
                sources[name] = json.load(f)
        v = ScorecardVerifier(self.sc, sources)
        results = v.verify_all()
        failures = [r for r in results if not r["passed"]]
        self.assertEqual(len(failures), 0,
                         "Failures: " + str([(r["category"], r["check"], r["detail"])
                                              for r in failures]))

    def test_real_verifier_check_count(self):
        if not self.available:
            self.skipTest("Real artifacts not available")
        v = ScorecardVerifier(self.sc)
        results = v.verify_all()
        self.assertGreaterEqual(len(results), 150)


class TestSchemaContract(unittest.TestCase):
    """Verify the scorecard matches the JSON Schema contract."""

    def setUp(self):
        self.tmpdir = "/tmp/test_schema_%d" % os.getpid()
        os.makedirs(self.tmpdir, exist_ok=True)
        paths = _write_fixtures(self.tmpdir)
        gen = ScorecardGenerator(
            backtest_path=paths["backtest"],
            tuner_path=paths["tuner"],
            forensics_path=paths["forensics"],
            health_path=paths["health"],
            acceptance_path=paths["acceptance"],
        )
        self.sc = gen.generate()

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_top_level_keys(self):
        expected = {"schema_version", "scorecard_meta", "artifact_sources",
                    "subsystem_grades", "consistency_checks",
                    "overall_verdict", "content_hash", "limitations"}
        self.assertEqual(set(self.sc.keys()), expected)

    def test_subsystem_has_required_fields(self):
        for name, sg in self.sc["subsystem_grades"].items():
            for field in ["score", "grade", "tool_verdict",
                          "key_metrics", "assessment"]:
                self.assertIn(field, sg, "%s missing %s" % (name, field))

    def test_consistency_check_has_required_fields(self):
        for cc in self.sc["consistency_checks"]:
            for field in ["check_id", "description", "tools_compared",
                          "outcome", "explanation"]:
                self.assertIn(field, cc)

    def test_verdict_has_required_fields(self):
        v = self.sc["overall_verdict"]
        for field in ["readiness", "composite_score", "grade",
                      "subsystem_summary", "consistency_summary",
                      "caveats", "recommendation"]:
            self.assertIn(field, v)

    def test_all_grades_valid(self):
        valid = {"A", "B", "C", "D", "F"}
        for name, sg in self.sc["subsystem_grades"].items():
            self.assertIn(sg["grade"], valid, "%s has invalid grade" % name)
        self.assertIn(self.sc["overall_verdict"]["grade"], valid)

    def test_all_outcomes_valid(self):
        valid = {"CONSISTENT", "CONFLICT", "PARTIAL", "SKIPPED"}
        for cc in self.sc["consistency_checks"]:
            self.assertIn(cc["outcome"], valid)

    def test_readiness_valid(self):
        valid = {"READY", "READY_WITH_CAVEATS", "NOT_READY"}
        self.assertIn(self.sc["overall_verdict"]["readiness"], valid)


if __name__ == "__main__":
    unittest.main()
