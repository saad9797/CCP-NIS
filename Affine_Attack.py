#!/usr/bin/env python3
"""
affine_tool_known.py

A minimal Affine known-plaintext solver. This file contains only the
known-plaintext attack plus the minimal CLI/interactive wrapper.

Usage (non-interactive):
  python affine_tool_known.py --ciphertext AXGGFZG --pairs H:A,O:X

Usage (interactive):
  python affine_tool_known.py
  -> the script will ask for ciphertext and for known pairs like H:A,O:X

The script prints results to stdout.
"""

import argparse
import string
import itertools
import math

ALPHABET = string.ascii_uppercase
N = 26
VALID_A = [a for a in range(1, 26) if math.gcd(a, 26) == 1]

# --- Utilities ---

def sanitize(text):
    return ''.join(ch for ch in (text or "").upper() if 'A' <= ch <= 'Z')

def letter_to_num(ch):
    return ord(ch) - ord('A')

def num_to_letter(n):
    return chr((n % 26) + ord('A'))

# Extended Euclidean algorithm + modular inverse

def egcd(a, b):
    if b == 0:
        return (a, 1, 0)
    g, x1, y1 = egcd(b, a % b)
    return (g, y1, x1 - (a // b) * y1)


def modinv(a, m):
    g, x, _ = egcd(a % m, m)
    if g != 1:
        return None
    return x % m

# Internal decryption used only by the solver

def _decrypt_with_key(ciphertext, a, b):
    s = sanitize(ciphertext)
    a_inv = modinv(a, N)
    if a_inv is None:
        raise ValueError(f"a={a} has no inverse mod {N}. Use a in {VALID_A}")
    return ''.join(num_to_letter((a_inv * (letter_to_num(ch) - b)) % N) for ch in s)

# --- Known-plaintext attack ---

def known_plaintext_solve(pairs):
    """pairs: list of tuples [('H','R'), ('E','C'), ...]
    Returns (a,b) or None if not found.
    """
    if len(pairs) < 2:
        raise ValueError("Need at least two plaintext-ciphertext letter pairs.")
    for (p1, c1), (p2, c2) in itertools.permutations(pairs, 2):
        x1, y1 = letter_to_num(p1), letter_to_num(c1)
        x2, y2 = letter_to_num(p2), letter_to_num(c2)
        dx = (x2 - x1) % N
        inv_dx = modinv(dx, N)
        if inv_dx is None:
            continue
        a = ((y2 - y1) * inv_dx) % N
        if math.gcd(a, N) != 1:
            continue
        b = (y1 - a * x1) % N
        return (a, b)
    return None

# --- CLI + interactive prompt ---

def parse_pairs_arg(s):
    res = []
    for part in (s or "").split(','):
        if ':' not in part:
            continue
        left, right = part.split(':', 1)
        left = left.strip().upper()
        right = right.strip().upper()
        if len(left) == 1 and len(right) == 1 and left.isalpha() and right.isalpha():
            res.append((left, right))
    return res


def interactive_prompt():
    print("Affine known-plaintext solver — interactive mode")
    while True:
        ct = input("Enter ciphertext (or 'quit' to exit): ")
        if ct.strip().lower() == 'quit':
            print("Goodbye")
            return
        pairs_raw = input("Enter known pairs as P:C,P:C (e.g. H:A,O:X): ")
        pairs = parse_pairs_arg(pairs_raw)
        if len(pairs) < 2:
            print("Need at least two valid pairs. Try again.")
            continue
        solved = known_plaintext_solve(pairs)
        if solved is None:
            print("Could not solve key from provided pairs (try different pairs).")
        else:
            a, b = solved
            print(f"Solved key: a={a}, b={b}")
            print("Decrypted plaintext (letters-only, uppercase):")
            print(_decrypt_with_key(ct, a, b))
        print("---")


def main():
    p = argparse.ArgumentParser(description="Affine known-plaintext solver")
    p.add_argument('--ciphertext', help='ciphertext for attack')
    p.add_argument('--pairs', help='known pairs like H:A,O:X')
    args = p.parse_args()

    if args.ciphertext is None and args.pairs is None:
        interactive_prompt()
        return

    if args.ciphertext is None or args.pairs is None:
        p.error("usage: both --ciphertext and --pairs are required for non-interactive mode")

    pairs = parse_pairs_arg(args.pairs)
    if len(pairs) < 2:
        p.error("need at least two valid pairs like H:A,O:X")

    solved = known_plaintext_solve(pairs)
    if solved is None:
        print("Could not solve key from the provided pairs (maybe pairs differences not invertible).")
        return
    a, b = solved
    print(f"Solved key: a={a}, b={b}")
    print("Decrypted plaintext (letters-only, uppercase):")
    print(_decrypt_with_key(args.ciphertext, a, b))

if __name__ == '__main__':
    main()
