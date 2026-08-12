import unittest
from unittest.mock import patch

import app
import homograph_engine

CLEAN_VT = {
    "available": True,
    "state": "REPORT_FOUND",
    "stats": {"malicious": 0, "suspicious": 0, "harmless": 20, "undetected": 2},
}


class UnicodeEngineTest(unittest.TestCase):
    def test_unicode_version_is_frozen(self):
        meta = homograph_engine.metadata()
        self.assertEqual(meta["unicode_security_version"], "17.0.0")
        self.assertEqual(len(meta["unicode_data_fingerprint"]), 16)

    def test_mixed_script_paypal_has_same_skeleton(self):
        candidate = "pаypаl"  # Cyrillic 'a' at positions 1 and 4
        self.assertEqual(
            homograph_engine.uts39_internal_skeleton(candidate),
            homograph_engine.uts39_internal_skeleton("paypal"),
        )
        profile = homograph_engine.unicode_profile(candidate)
        self.assertTrue(profile["mixed_script"])
        self.assertIn("Latin", profile["scripts"])
        self.assertIn("Cyrillic", profile["scripts"])

    def test_whole_script_confusable_is_classified(self):
        analysis = homograph_engine.classify_confusable("аррӏе", "apple", punycode=True)
        self.assertTrue(analysis["skeleton_match"])
        self.assertEqual(analysis["confusable_class"], "WHOLE_SCRIPT_CONFUSABLE")
        self.assertEqual(analysis["attack_type"], "PUNYCODE_HOMOGRAPH")

    def test_character_evidence_contains_codepoint_and_script(self):
        evidence = homograph_engine.character_evidence("а")
        self.assertEqual(evidence[0]["codepoint"], "U+0430")
        self.assertEqual(evidence[0]["script"], "Cyrillic")
        self.assertEqual(evidence[0]["prototype"], "a")

    def test_default_ignorable_removed_from_internal_skeleton(self):
        self.assertEqual(
            homograph_engine.uts39_internal_skeleton("pay\u200dpal"),
            homograph_engine.uts39_internal_skeleton("paypal"),
        )


class HomographPipelineTest(unittest.TestCase):
    def setUp(self):
        self.public_host = patch.object(app, "ensure_public_host", lambda _host: None)
        self.redirect = patch.object(app, "resolve_safe_url_with_trace", lambda url: (url, []))
        self.vt = patch.object(app, "check_virustotal", lambda _url: CLEAN_VT)
        self.age = patch.object(app, "get_domain_age", lambda _domain: 1000)
        for patcher in (self.public_host, self.redirect, self.vt, self.age):
            patcher.start()

    def tearDown(self):
        for patcher in (self.age, self.vt, self.redirect, self.public_host):
            patcher.stop()

    def test_punycode_homograph_has_dedicated_summary(self):
        result = app.analyze_url("https://xn--80ak6aa92e.com")
        self.assertEqual(result["status"], "BAHAYA")
        self.assertTrue(result["homograph"]["detected"])
        self.assertEqual(result["homograph"]["homograph_score"], 100)
        self.assertEqual(result["homograph"]["matched_brand"], "Apple")
        self.assertGreaterEqual(len(result["homograph"]["character_evidence"]), 1)

    def test_same_brand_label_different_tld_not_automatically_danger(self):
        result = app.analyze_url("https://google.org")
        self.assertEqual(result["status"], "PERINGATAN")
        self.assertFalse(result["homograph"]["detected"])
        self.assertEqual(result["homograph"]["homograph_score"], 0)
        signal = next(s for s in result["explainability"]["signals"] if s["code"] == "BRAND_TLD_MISMATCH")
        self.assertEqual(signal["level"], "warning")
        visual = next(s for s in result["explainability"]["signals"] if s["code"] == "VISUAL_DISTANCE_SCORE")
        self.assertEqual(visual["level"], "info")
        self.assertEqual(visual["score_impact"], 0)

    def test_official_brand_domain_remains_safe_when_other_signals_clean(self):
        result = app.analyze_url("https://apple.com")
        self.assertEqual(result["status"], "AMAN")
        self.assertFalse(result["homograph"]["detected"])

    def test_external_evidence_failure_marks_partial_not_false_complete(self):
        unavailable = {"available": False, "state": "HTTP_429", "stats": {}}
        with patch.object(app, "check_virustotal", lambda _url: unavailable), patch.object(
            app, "get_domain_age", lambda _domain: None
        ):
            result = app.analyze_url("https://contohlama.xyz")
        self.assertEqual(result["status"], "AMAN")
        self.assertEqual(result["analysis_state"], "PARTIAL")
        self.assertFalse(result["evidence_coverage"]["virustotal"])
        self.assertFalse(result["evidence_coverage"]["whois"])
        self.assertTrue(result["evidence_coverage"]["redirect"])


    def test_homograph_core_is_network_free_and_supports_test_tld(self):
        with patch.object(app, "ensure_public_host", side_effect=AssertionError("DNS must not run")), patch.object(
            app, "resolve_safe_url_with_trace", side_effect=AssertionError("HTTP must not run")
        ), patch.object(app, "check_virustotal", side_effect=AssertionError("VT must not run")), patch.object(
            app, "get_domain_age", side_effect=AssertionError("WHOIS must not run")
        ):
            result = app.analyze_homograph_core("https://pаypаl.test")
        self.assertEqual(result["analysis_mode"], "homograph_core")
        self.assertFalse(result["network_used"])
        self.assertIsNone(result["phishing_verdict"])
        self.assertTrue(result["homograph_detected"])
        self.assertEqual(result["homograph"]["matched_brand"], "PayPal")
        self.assertEqual(result["unicode_profile"]["resolved_script_set"], [])

    def test_homograph_core_punycode_apple(self):
        result = app.analyze_homograph_core("xn--80ak6aa92e.test")
        self.assertTrue(result["homograph_detected"])
        self.assertEqual(result["homograph"]["matched_brand"], "Apple")
        self.assertEqual(result["classification"], "HOMOGRAPH_CONFUSABLE")

    def test_homograph_core_reports_invalid_idna(self):
        result = app.analyze_homograph_core("😀.test")
        self.assertEqual(result["classification"], "INVALID_IDNA")
        self.assertFalse(result["idna"]["valid"])

    def test_config_exposes_unicode_research_metadata(self):
        client = app.app.test_client()
        payload = client.get("/api/config").get_json()
        self.assertEqual(payload["unicode_security"]["unicode_security_version"], "17.0.0")
        self.assertTrue(payload["protected_brands"])


if __name__ == "__main__":
    unittest.main()
