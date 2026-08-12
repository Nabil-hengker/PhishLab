import unittest

import idna_engine
import homograph_engine


class Idna2008Uts46Test(unittest.TestCase):
    def test_uts46_maps_uppercase_before_idna2008(self):
        result = idna_engine.process_label("Königsgäßchen")
        self.assertTrue(result["valid"])
        self.assertTrue(result["alabel"].startswith("xn--"))
        self.assertEqual(result["ulabel"], "königsgäßchen")

    def test_nontransitional_sharp_s_is_preserved(self):
        result = idna_engine.process_hostname("faß.de")
        self.assertTrue(result["valid"])
        self.assertEqual(result["unicode_hostname"], "faß.de")
        self.assertTrue(result["ascii_hostname"].startswith("xn--fa-hia."))

    def test_invalid_emoji_label_is_rejected(self):
        result = idna_engine.process_hostname("😀.test")
        self.assertFalse(result["valid"])
        self.assertTrue(result["errors"])

    def test_idna_metadata_records_unicode_data(self):
        meta = idna_engine.metadata()
        self.assertEqual(meta["processing"], "IDNA2008+UTS46-nontransitional")
        self.assertEqual(meta["idna_data_unicode_version"], "17.0.0")


class ResolvedScriptSetTest(unittest.TestCase):
    def test_script_extensions_middle_dot_contains_latin(self):
        self.assertIn("Latin", homograph_engine.script_extensions("·"))

    def test_ascii_with_common_hyphen_resolves_latin(self):
        self.assertEqual(homograph_engine.resolved_script_set("abc-def"), frozenset({"Latin"}))

    def test_mixed_latin_cyrillic_resolves_empty(self):
        self.assertEqual(homograph_engine.resolved_script_set("pаypаl"), frozenset())
        self.assertTrue(homograph_engine.unicode_profile("pаypаl")["mixed_script"])

    def test_japanese_hiragana_katakana_resolves_jpan(self):
        self.assertIn("Jpan", homograph_engine.resolved_script_set("ねガ"))
        self.assertFalse(homograph_engine.unicode_profile("ねガ")["mixed_script"])

    def test_han_example_is_not_false_mixed(self):
        resolved = homograph_engine.resolved_script_set("〆切")
        self.assertIn("Han", resolved)
        self.assertIn("Jpan", resolved)
        self.assertFalse(homograph_engine.unicode_profile("〆切")["mixed_script"])


if __name__ == "__main__":
    unittest.main()
