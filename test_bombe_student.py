"""Student tests for the Phase 2 Bombe-inspired simulator.

Keep this file beside bombe_starter_simplified.py and enigma_starter_simplified.py.
Run with:
    python -m unittest -v test_bombe_student.py

The handout asks for at least three extra tests: an invalid crib, a
contradiction, and a false positive / nonunique candidate. Those are the first
three groups below. The last group reproduces the results for both classroom
intercepts (Case A: no plugboard, Case B: guided plugboard search).
"""
import unittest

from bombe_starter_simplified import (
    BombeSimulator, CandidateChecker, CribMenu, _assign, crib_alignments,
    normalize,
)

ORDER = ("I", "II", "III")
CRIB = "WETTERVORHERSAGE"
CIPHER_A = "CLLRHUOGSYSDBJNMEBPBEVSGHYBSB"       # Case A: plugboard disabled
CIPHER_B = "PBFOFEPATRCLANWUMDYLLECSCMBTU"       # Case B: unknown plugboard
PLAINTEXT = "WETTERVORHERSAGEFOLGTAMMORGEN"

# Independent fixture, the same one the public tests use.
PUBLIC_CIPHERTEXT = "ICXMSKDITVZQCTWTMBOYI"
PUBLIC_CRIB = "CRYPTOGRAPHYANDCODING"


class TestInvalidCrib(unittest.TestCase):
    """Required test type 1: invalid cribs must be rejected cleanly."""

    def test_crib_without_letters_is_rejected(self):
        with self.assertRaises(ValueError):
            BombeSimulator(CIPHER_A, "1234 !!")

    def test_crib_longer_than_ciphertext_has_no_alignment(self):
        self.assertEqual(crib_alignments("AB", "ABC"), [])
        self.assertEqual(BombeSimulator("AB", "ABC").alignments(), [])

    def test_menu_rejects_offset_with_same_letter_collision(self):
        # Offset 0 puts plaintext A over ciphertext A, which Enigma can never
        # produce, so the menu must refuse it (offsets 1-3 would be allowed).
        with self.assertRaises(ValueError):
            CribMenu("AXYZ", "A", 0)
        with self.assertRaises(ValueError):
            CribMenu("AXYZ", "A", 99)           # out of bounds

    def test_normalize_rejects_non_text(self):
        with self.assertRaises(ValueError):
            normalize(12345)


class TestContradiction(unittest.TestCase):
    """Required test type 2: contradictory plugboard hypotheses are rejected."""

    def test_assign_rejects_conflicting_reciprocal_pair(self):
        mapping = {}
        _assign(mapping, "A", "B")
        self.assertEqual(mapping, {"A": "B", "B": "A"})
        with self.assertRaises(ValueError):
            _assign(mapping, "A", "C")          # A is already paired with B
        with self.assertRaises(ValueError):
            _assign(mapping, "C", "B")          # B is already paired with A

    def test_wrong_partner_leads_to_contradiction(self):
        attack = BombeSimulator(PUBLIC_CIPHERTEXT, PUBLIC_CRIB)
        with self.assertRaises(ValueError):
            attack.propagate(attack.menu(0), ORDER, "ABC", "C", "A")

    def test_pair_limit_is_enforced(self):
        attack = BombeSimulator(PUBLIC_CIPHERTEXT, PUBLIC_CRIB)
        # The correct hypothesis needs 3 pairs, so a limit of 2 must fail.
        with self.assertRaises(ValueError):
            attack.propagate(attack.menu(0), ORDER, "ABC", "C", "M", max_pairs=2)

    def test_wrong_windows_are_all_rejected_in_case_b(self):
        attack = BombeSimulator(CIPHER_B, CRIB)
        stops = attack.run_menu(attack.menu(0), ORDER, ["AAA", "ZZZ"])
        self.assertEqual(stops, [])             # every partner contradicts


class TestFalsePositiveAndNonunique(unittest.TestCase):
    """Required test type 3: short cribs give nonunique candidates."""

    def test_two_letter_crib_has_many_matching_windows(self):
        attack = BombeSimulator(CIPHER_A, "WE")
        matches = attack.search_no_plugboard(orders=[ORDER], offsets=[0])
        windows = [m[1] for m in matches]
        self.assertGreater(len(matches), 1)     # not unique
        self.assertIn("MCK", windows)           # the true key is among them

    def test_false_positive_matches_crib_but_not_the_message(self):
        attack = BombeSimulator(CIPHER_A, "WE")
        matches = attack.search_no_plugboard(orders=[ORDER], offsets=[0])
        wrong = next(m for m in matches if m[1] != "MCK")
        result = CandidateChecker(CIPHER_A, "WE", 0).check(wrong[0], wrong[1])
        self.assertTrue(result["matches_crib"])             # crib matches...
        self.assertNotEqual(result["plaintext"], PLAINTEXT)  # ...text is wrong

    def test_partial_pairs_are_not_a_complete_key(self):
        checker = CandidateChecker(CIPHER_B, CRIB, 0)
        for partial in (("AT", "EN"), ("AT", "RS"), ("EN", "RS"), ()):
            with self.subTest(pairs=partial):
                self.assertFalse(checker.check(ORDER, "PRA", partial)["matches_crib"])


class TestClassroomIntercepts(unittest.TestCase):
    """Reproducible results for the two classroom intercepts."""

    def test_case_a_alignments_and_unique_key(self):
        attack = BombeSimulator(CIPHER_A, CRIB)
        self.assertEqual(attack.alignments(), [0, 2, 3, 4, 7, 8, 11, 13])
        self.assertEqual(attack.search_no_plugboard(orders=[ORDER]),
                         [(ORDER, "MCK", 0)])

    def test_case_a_full_decryption(self):
        result = CandidateChecker(CIPHER_A, CRIB, 0).check(ORDER, "MCK")
        self.assertTrue(result["matches_crib"])
        self.assertEqual(result["plaintext"], PLAINTEXT)

    def test_case_b_single_partial_stop_and_full_check(self):
        attack = BombeSimulator(CIPHER_B, CRIB)
        menu = attack.menu(0)
        self.assertEqual(menu.suggested_test_letter(), "E")
        stops = attack.run_menu(menu, ORDER, ["AAA", "PRA", "ZZZ"])
        self.assertEqual(len(stops), 1)
        self.assertEqual(stops[0]["positions"], "PRA")
        self.assertEqual(stops[0]["pairs"], ("AT", "EN", "RS"))
        result = CandidateChecker(CIPHER_B, CRIB, 0).check(ORDER, "PRA", stops[0]["pairs"])
        self.assertTrue(result["matches_crib"])
        self.assertEqual(result["plaintext"], PLAINTEXT)

    def test_menu_edges_are_read_only(self):
        menu = BombeSimulator(CIPHER_B, CRIB).menu(0)
        self.assertIsInstance(menu.edges, tuple)
        with self.assertRaises(AttributeError):
            menu.offset = 5


if __name__ == "__main__":
    unittest.main()
