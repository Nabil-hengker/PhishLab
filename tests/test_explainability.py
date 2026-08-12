import io
import unittest
from unittest.mock import patch

import app


CLEAN_VT = {
    "available": True,
    "malicious": False,
    "state": "REPORT_FOUND",
    "stats": {
        "malicious": 0,
        "suspicious": 0,
        "harmless": 10,
        "undetected": 2,
    },
}


class ExplainabilityTest(unittest.TestCase):
    def setUp(self):
        self.public_host = patch.object(app, "ensure_public_host", lambda _host: None)
        self.redirect = patch.object(
            app,
            "resolve_safe_url_with_trace",
            lambda url: (url, []),
        )
        self.vt = patch.object(app, "check_virustotal", lambda _url: CLEAN_VT)
        self.public_host.start()
        self.redirect.start()
        self.vt.start()

    def tearDown(self):
        self.vt.stop()
        self.redirect.stop()
        self.public_host.stop()

    def test_protected_domain_is_explained_without_score_bonus(self):
        with patch.object(app, "get_domain_age", lambda _domain: 1000):
            result = app.analyze_url("https://google.com")

        self.assertEqual(result["status"], "AMAN")
        self.assertEqual(result["risk_score"], 0)
        self.assertIn("explainability", result)
        self.assertTrue(
            any(
                signal["code"] == "PROTECTED_DOMAIN_REFERENCE"
                and signal["score_impact"] == 0
                for signal in result["explainability"]["signals"]
            )
        )

    def test_typosquatting_is_critical(self):
        with patch.object(app, "get_domain_age", lambda _domain: 1000):
            result = app.analyze_url("https://gooogle.com")

        self.assertEqual(result["status"], "BAHAYA")
        self.assertTrue(
            any(
                signal["code"] == "VISUAL_DISTANCE_SCORE" and signal["level"] == "critical"
                for signal in result["explainability"]["signals"]
            )
        )

    def test_young_domain_is_suspicious(self):
        with patch.object(app, "get_domain_age", lambda _domain: 10):
            result = app.analyze_url("https://contohbaru.xyz")

        self.assertEqual(result["status"], "MENCURIGAKAN")
        self.assertGreaterEqual(result["risk_score"], 50)

    def test_unknown_old_domain_is_safe_when_no_risk_signal(self):
        with patch.object(app, "get_domain_age", lambda _domain: 1000):
            result = app.analyze_url("https://contohlama.xyz")

        self.assertEqual(result["status"], "AMAN")
        self.assertEqual(result["risk_score"], 0)
        reference_signal = next(
            signal
            for signal in result["explainability"]["signals"]
            if signal["code"] == "PROTECTED_DOMAIN_REFERENCE"
        )
        self.assertEqual(reference_signal["level"], "info")
        self.assertEqual(reference_signal["score_impact"], 0)


    def test_single_suspicious_virustotal_is_warning_not_danger(self):
        weak_vt = {
            "available": True,
            "malicious": True,  # field lama diabaikan oleh penilaian bertingkat
            "state": "REPORT_FOUND",
            "stats": {
                "malicious": 0,
                "suspicious": 1,
                "harmless": 58,
                "undetected": 33,
            },
        }
        with patch.object(app, "check_virustotal", lambda _url: weak_vt), patch.object(
            app, "get_domain_age", lambda _domain: 1000
        ):
            result = app.analyze_url("https://contohlama.xyz")

        self.assertEqual(result["status"], "PERINGATAN")
        vt_signal = next(
            signal
            for signal in result["explainability"]["signals"]
            if signal["code"] == "VIRUSTOTAL_REPUTATION"
        )
        self.assertEqual(vt_signal["score_impact"], 15)
        self.assertEqual(vt_signal["level"], "warning")
        self.assertNotEqual(result["status"], "BAHAYA")

    def test_multiple_malicious_virustotal_is_critical(self):
        strong_vt = {
            "available": True,
            "malicious": True,
            "state": "REPORT_FOUND",
            "stats": {
                "malicious": 3,
                "suspicious": 0,
                "harmless": 40,
                "undetected": 10,
            },
        }
        with patch.object(app, "check_virustotal", lambda _url: strong_vt), patch.object(
            app, "get_domain_age", lambda _domain: 1000
        ):
            result = app.analyze_url("https://contohlama.xyz")

        self.assertEqual(result["status"], "BAHAYA")
        vt_signal = next(
            signal
            for signal in result["explainability"]["signals"]
            if signal["code"] == "VIRUSTOTAL_REPUTATION"
        )
        self.assertEqual(vt_signal["score_impact"], 100)
        self.assertEqual(vt_signal["level"], "critical")

    def test_protected_domain_does_not_bypass_critical_virustotal(self):
        strong_vt = {
            "available": True,
            "malicious": True,
            "state": "REPORT_FOUND",
            "stats": {
                "malicious": 3,
                "suspicious": 0,
                "harmless": 40,
                "undetected": 10,
            },
        }
        with patch.object(app, "check_virustotal", lambda _url: strong_vt), patch.object(
            app, "get_domain_age", lambda _domain: 1000
        ):
            result = app.analyze_url("https://google.com")

        self.assertEqual(result["status"], "BAHAYA")
        reference_signal = next(
            signal
            for signal in result["explainability"]["signals"]
            if signal["code"] == "PROTECTED_DOMAIN_REFERENCE"
        )
        self.assertEqual(reference_signal["score_impact"], 0)

    def test_punycode_visual_homograph_is_critical(self):
        with patch.object(app, "get_domain_age", lambda _domain: 1000):
            result = app.analyze_url("https://xn--80ak6aa92e.com")

        self.assertEqual(result["status"], "BAHAYA")
        homograph = next(
            signal
            for signal in result["explainability"]["signals"]
            if signal["code"] == "HOMOGRAPH_CONFUSABLE"
        )
        self.assertEqual(homograph["level"], "critical")
        self.assertEqual(result["homograph"]["homograph_score"], 100)
        self.assertEqual(result["homograph"]["homograph_type"], "PUNYCODE_HOMOGRAPH")
        self.assertTrue(homograph["details"]["character_evidence"])
        self.assertTrue(
            any(signal["code"] == "PUNYCODE_DECODE" for signal in result["explainability"]["signals"])
        )

    def test_subdomain_brand_is_not_treated_as_root_domain(self):
        with patch.object(app, "get_domain_age", lambda _domain: 1000):
            result = app.analyze_url("https://paypal.com.evil.com")

        self.assertEqual(result["metadata"]["subdomain"], "paypal.com")
        self.assertEqual(result["metadata"]["root_domain"], "evil.com")
        self.assertEqual(result["status"], "BAHAYA")
        signal = next(
            signal
            for signal in result["explainability"]["signals"]
            if signal["code"] == "SUBDOMAIN_IMPERSONATION"
        )
        self.assertEqual(signal["level"], "critical")

    def test_visual_typo_combines_levenshtein_and_jaro_winkler(self):
        with patch.object(app, "get_domain_age", lambda _domain: 1000):
            result = app.analyze_url("https://gooogle.com")

        self.assertEqual(result["status"], "BAHAYA")
        signal = next(
            signal
            for signal in result["explainability"]["signals"]
            if signal["code"] == "VISUAL_DISTANCE_SCORE"
        )
        self.assertIn("Levenshtein=1", signal["evidence"])
        self.assertIn("Jaro-Winkler=", signal["evidence"])


    def test_shortener_hidden_homograph_is_analyzed_on_final_url(self):
        chain = [{
            "hop": 1,
            "status_code": 301,
            "method": "HEAD",
            "shortener_source": True,
            "from": "https://bit.ly/demo",
            "to": "https://xn--80ak6aa92e.com/",
        }]
        with patch.object(
            app,
            "resolve_safe_url_with_trace",
            lambda _url: ("https://xn--80ak6aa92e.com/", chain),
        ), patch.object(app, "get_domain_age", lambda _domain: 1000):
            result = app.analyze_url("https://bit.ly/demo")

        self.assertEqual(result["status"], "BAHAYA")
        self.assertEqual(result["metadata"]["final_url"], "https://xn--80ak6aa92e.com/")
        self.assertTrue(any(
            signal["code"] == "SHORTENER_RESOLVED"
            for signal in result["explainability"]["signals"]
        ))
        self.assertTrue(any(
            signal["code"] == "HOMOGRAPH_CONFUSABLE" and signal["level"] == "critical"
            for signal in result["explainability"]["signals"]
        ))


class RedirectResolutionTest(unittest.TestCase):
    class FakeResponse:
        def __init__(self, status_code, location=None):
            self.status_code = status_code
            self.headers = {} if location is None else {"Location": location}
        def close(self):
            pass

    def test_shortener_head_resolves_to_punycode_final_url(self):
        calls = []

        class FakeSession:
            def head(self, url, **kwargs):
                calls.append(("HEAD", url))
                return RedirectResolutionTest.FakeResponse(301, "https://xn--80ak6aa92e.com/")
            def get(self, url, **kwargs):
                calls.append(("GET", url))
                return RedirectResolutionTest.FakeResponse(200)

        with patch.object(app, "HTTP_SESSION", FakeSession()), patch.object(
            app, "ensure_public_host", lambda _host: None
        ):
            final_url, chain = app.resolve_safe_url_with_trace("https://bit.ly/test")

        self.assertEqual(final_url, "https://xn--80ak6aa92e.com/")
        self.assertEqual(len(chain), 1)
        self.assertEqual(chain[0]["method"], "HEAD")
        self.assertEqual(calls[0][0], "HEAD")

    def test_shortener_uses_get_fallback_when_head_does_not_redirect(self):
        calls = []

        class FakeSession:
            def head(self, url, **kwargs):
                calls.append(("HEAD", url))
                if "bit.ly" in url:
                    return RedirectResolutionTest.FakeResponse(200)
                return RedirectResolutionTest.FakeResponse(200)
            def get(self, url, **kwargs):
                calls.append(("GET", url))
                return RedirectResolutionTest.FakeResponse(302, "https://example.com/")

        with patch.object(app, "HTTP_SESSION", FakeSession()), patch.object(
            app, "ensure_public_host", lambda _host: None
        ):
            final_url, chain = app.resolve_safe_url_with_trace("https://bit.ly/test")

        self.assertEqual(final_url, "https://example.com/")
        self.assertEqual(chain[0]["method"], "GET")
        self.assertIn(("GET", "https://bit.ly/test"), calls)



class BatchCsvTest(unittest.TestCase):
    def test_parse_csv_with_url_header(self):
        raw = b"url,label\nhttps://example.com,one\nhttps://google.com,two\n"
        items = app.parse_batch_csv_bytes(raw)
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]["row"], 2)
        self.assertEqual(items[0]["url"], "https://example.com")

    def test_parse_csv_without_header_uses_first_column(self):
        raw = b"https://example.com,alpha\nhttps://google.com,beta\n"
        items = app.parse_batch_csv_bytes(raw)
        self.assertEqual([item["url"] for item in items], [
            "https://example.com",
            "https://google.com",
        ])

    def test_parse_semicolon_csv_and_link_header(self):
        raw = b"name;link\nA;https://example.com\nB;https://google.com\n"
        items = app.parse_batch_csv_bytes(raw)
        self.assertEqual(len(items), 2)
        self.assertEqual(items[1]["url"], "https://google.com")

    def test_batch_parse_endpoint_accepts_csv_upload(self):
        client = app.app.test_client()
        response = client.post(
            "/api/batch/parse",
            data={
                "file": (io.BytesIO(b"url\nhttps://example.com\nhttps://google.com\n"), "targets.csv")
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["count"], 2)
        self.assertEqual(payload["engine_version"], app.APP_VERSION)

    def test_batch_check_endpoint_returns_summary_and_detail(self):
        fake_result = {
            "status": "PERINGATAN",
            "message": "test",
            "engine_version": app.APP_VERSION,
            "risk_score": 15,
            "risk_label": "RENDAH",
            "metadata": {
                "normalized_url": "https://example.com/",
                "final_url": "https://example.com/",
                "hostname": "example.com",
                "root_domain": "example.com",
                "redirect_count": 0,
            },
            "explainability": {
                "signals": [],
                "decision_path": [],
                "redirect_chain": [],
                "recommendations": [],
            },
        }
        client = app.app.test_client()
        with patch.object(app, "run_url_scan", lambda _url: fake_result):
            response = client.post("/api/batch/check", json={"url": "https://example.com"})
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["summary"]["status"], "PERINGATAN")
        self.assertEqual(payload["detail"]["risk_score"], 15)

    def test_compact_batch_result_extracts_vt_and_reasons(self):
        result = {
            "status": "PERINGATAN",
            "risk_score": 15,
            "risk_label": "RENDAH",
            "engine_version": app.APP_VERSION,
            "metadata": {
                "normalized_url": "https://example.com/",
                "final_url": "https://example.com/",
                "root_domain": "example.com",
                "redirect_count": 0,
            },
            "explainability": {
                "signals": [
                    {
                        "code": "VIRUSTOTAL_REPUTATION",
                        "title": "Reputasi VirusTotal",
                        "level": "warning",
                        "evidence": "malicious=0, suspicious=1, harmless=58, undetected=33",
                    }
                ]
            },
        }
        summary = app.compact_batch_result("example.com", result)
        self.assertEqual(summary["virustotal"]["suspicious"], 1)
        self.assertIn("Reputasi VirusTotal", summary["primary_reasons"])


if __name__ == "__main__":
    unittest.main()

class ResearchReadinessTest(unittest.TestCase):
    def test_batch_parser_preserves_research_metadata(self):
        raw = (
            b"id,url,ground_truth,category,source,attack_type,dataset_split\n"
            b"1,https://example.com,benign,top-site,Tranco,legitimate,test\n"
        )
        rows = app.parse_batch_csv_bytes(raw)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["url"], "https://example.com")
        self.assertEqual(rows[0]["metadata"]["ground_truth"], "benign")
        self.assertEqual(rows[0]["metadata"]["category"], "top-site")
        self.assertEqual(rows[0]["metadata"]["source"], "Tranco")
        self.assertEqual(rows[0]["metadata"]["attack_type"], "legitimate")
        self.assertEqual(rows[0]["metadata"]["dataset_split"], "test")

    def test_config_endpoint_exposes_frozen_configuration(self):
        client = app.app.test_client()
        response = client.get("/api/config")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["engine_version"], app.APP_VERSION)
        self.assertEqual(payload["config_fingerprint"], app.CONFIG_FINGERPRINT)
        self.assertEqual(payload["experiment_config"], app.EXPERIMENT_CONFIG)
        self.assertIn("google.com", payload["protected_domains"])

    def test_health_contains_experiment_identity(self):
        client = app.app.test_client()
        response = client.get("/health")
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["version"], app.APP_VERSION)
        self.assertEqual(payload["experiment_id"], app.EXPERIMENT_ID)
        self.assertEqual(payload["config_fingerprint"], app.CONFIG_FINGERPRINT)

    def test_error_classifier_distinguishes_dns_and_ssrf(self):
        self.assertEqual(
            app.classify_scan_error(ValueError("Hostname tidak dapat ditemukan.")),
            "DNS_UNRESOLVED",
        )
        self.assertEqual(
            app.classify_scan_error(ValueError("Hostname mengarah ke jaringan internal atau nonpublik.")),
            "SSRF_BLOCKED",
        )

    def test_config_fingerprint_is_deterministic_shape(self):
        self.assertEqual(len(app.CONFIG_FINGERPRINT), 16)
        self.assertRegex(app.CONFIG_FINGERPRINT, r"^[0-9a-f]{16}$")
