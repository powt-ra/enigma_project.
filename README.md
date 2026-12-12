# Enigma I Simulator (simplified)

A text-based three-rotor Enigma I simulator in Python 3.10+ (standard library only).

## How to run
    python enigma.py
Enter the starting windows (e.g. AAA), optional plugboard pairs (e.g. AB CD) and a message.

## How to test
    python -m unittest -v test_enigma_student.py

## Limitations
- Rotors I, II, III and reflector B only; all ring settings are fixed at A.
- Only letters A-Z are processed; spaces, digits and punctuation are discarded
  and do not step the rotors.
- Decryption needs a fresh machine with the same starting windows and plugboard.
- No GUI, network protocol, or Bombe/codebreaking in phase 1.