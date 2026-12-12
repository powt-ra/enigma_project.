"""Student tests for the simplified Enigma simulator (ring settings fixed at A).

Run with:
    python -m unittest -v test_enigma_student.py

Every test builds its own objects, so the tests are independent of each other.
"""
import unittest

from enigma_starter_simplified import ALPHABET, ROTOR_SPECS, Plugboard, Rotor, make_machine


def make_rotor_one(position="A"):
    """Return a fresh Rotor I with the historical wiring and notch."""
    wiring, notch = ROTOR_SPECS["I"]
    return Rotor("I", wiring, notch, position)


class TestEnigmaStudent(unittest.TestCase):
    def test_reference_vectors(self):
        """Both public reference vectors (rotors I-II-III, AAA, no plugboard)."""
        self.assertEqual(make_machine().process_text("AAAAA"), "BDZGO")
        self.assertEqual(make_machine().process_text("HELLOWORLD"), "ILBDAAMTAZ")

    def test_plugboard_rejects_invalid_pairs(self):
        """Invalid-input test: overlapping, self-paired and malformed pairs."""
        with self.assertRaises(ValueError):
            Plugboard(("AB", "BC"))          # B is used twice
        with self.assertRaises(ValueError):
            Plugboard(("AA",))               # a letter paired with itself
        with self.assertRaises(ValueError):
            Plugboard(("A",))                # a pair needs two letters

    def test_rotor_position_validation(self):
        """A valid letter updates the window; invalid input is rejected."""
        rotor = make_rotor_one()
        rotor.position = "d"                 # lowercase is accepted
        self.assertEqual(rotor.position, "D")
        for bad_value in ("?", "AB", "", 5):
            with self.assertRaises(ValueError):
                rotor.position = bad_value
        self.assertEqual(rotor.position, "D")    # unchanged after bad input

    def test_forward_backward_inversion(self):
        """backward(forward(x)) == x for every window position and signal."""
        rotor = make_rotor_one()
        for letter in ALPHABET:
            rotor.position = letter
            for signal in range(26):
                self.assertEqual(rotor.backward(rotor.forward(signal)), signal)

    def test_double_stepping(self):
        """The middle rotor double-steps: ADU -> ADV -> AEW -> BFX."""
        machine = make_machine(positions="ADU")
        seen = []
        for _ in range(3):
            machine._step_rotors()
            seen.append(machine.positions)
        self.assertEqual(seen, ["ADV", "AEW", "BFX"])

    def test_nonletters_do_not_step_rotors(self):
        """Spaces, digits and punctuation are discarded without stepping."""
        machine = make_machine()
        self.assertEqual(machine.process_text("! 123"), "")
        self.assertEqual(machine.positions, "AAA")
        spaced = make_machine().process_text("HELLO, WORLD 2026!")
        plain = make_machine().process_text("HELLOWORLD")
        self.assertEqual(spaced, plain)

    def test_round_trip_with_fresh_machines(self):
        """Decrypt with a NEW machine that has the same starting settings."""
        settings = dict(positions="MCK", pairs=("AB", "CD", "EF"))
        ciphertext = make_machine(**settings).process_text("ATTACK")
        self.assertEqual(make_machine(**settings).process_text(ciphertext), "ATTACK")

    def test_set_positions_is_atomic(self):
        """An invalid reset must not change any rotor window."""
        machine = make_machine(positions="ADU")
        with self.assertRaises(ValueError):
            machine.set_positions("A?A")
        self.assertEqual(machine.positions, "ADU")
        machine.set_positions("bfx")
        self.assertEqual(machine.positions, "BFX")


if __name__ == "__main__":
    unittest.main()
