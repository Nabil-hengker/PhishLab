import unittest

from scripts import generate_homograph_dataset as generator


class ControlledGeneratorTest(unittest.TestCase):
    def setUp(self):
        self.brand = {"brand": "PayPal", "official_domain": "paypal.com", "category": "financial"}

    def test_generated_targets_use_reserved_test_suffix(self):
        rows, _counter, _warnings = generator.generate_for_brand(self.brand, "development", 1)
        self.assertTrue(rows)
        self.assertTrue(all(row["url"].endswith(".test") for row in rows))
        self.assertTrue(all(row["network_safe"] == "true" for row in rows))

    def test_generator_includes_benign_control(self):
        rows, _counter, _warnings = generator.generate_for_brand(self.brand, "development", 1)
        controls = [row for row in rows if row["ground_truth"] == "benign"]
        self.assertEqual(len(controls), 1)
        self.assertEqual(controls[0]["attack_type"], "BENIGN_ASCII_REFERENCE")

    def test_attack_variants_are_idna_valid_and_skeleton_confusable(self):
        rows, _counter, _warnings = generator.generate_for_brand(self.brand, "development", 1)
        for row in rows:
            if row["ground_truth"] != "phishing":
                continue
            processed = generator.idna_engine.process_label(row["variant_unicode"])
            self.assertTrue(processed["valid"])
            self.assertEqual(
                generator.homograph_engine.uts39_internal_skeleton(row["variant_unicode"]),
                generator.homograph_engine.uts39_internal_skeleton("paypal"),
            )

    def test_family_id_is_stable_within_brand(self):
        rows, _counter, _warnings = generator.generate_for_brand(self.brand, "development", 1)
        self.assertEqual({row["family_id"] for row in rows}, {"paypal-controlled-v1"})


if __name__ == "__main__":
    unittest.main()
