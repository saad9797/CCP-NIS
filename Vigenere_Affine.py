#!/usr/bin/env python3
"""
combined_cipher_tool_clean.py

Implements:
 - Vigenere encrypt/decrypt (Functions 1-a, 1-b)
 - Affine encrypt/decrypt (Functions 2-a, 2-b)
 - Combined encrypt (3-a): Vigenere -> Affine
 - Combined decrypt (3-b): Affine -> Vigenere

Interactive prompts:
 - Choose mode: encrypt / decrypt / quit
 - Vigenere key length must be >= 10 before calling encryption/decryption functions.
"""

import math
import string
import sys

# ---------------------------
# Utilities
# ---------------------------
ALPHA = string.ascii_uppercase
A2I = {c: i for i, c in enumerate(ALPHA)}
I2A = {i: c for i, c in enumerate(ALPHA)}
VALID_A = [a for a in range(1, 26) if math.gcd(a, 26) == 1]
N = 26

def sanitize(text):
    return ''.join(ch for ch in text.upper() if ch in ALPHA)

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

# ---------------------------
# Function 1-a / 1-b: Vigenere
# ---------------------------
def function_1a_vigenere_encrypt(plaintext, key):
    """Vigenere encrypt. Requires key length >= 10 (checked by caller)."""
    pt = sanitize(plaintext)
    k = sanitize(key)
    if len(k) == 0:
        raise ValueError("Vigenere key is empty after sanitization.")
    ct_chars = []
    for i, ch in enumerate(pt):
        ki = A2I[k[i % len(k)]]
        ci = (A2I[ch] + ki) % 26
        ct_chars.append(I2A[ci])
    return ''.join(ct_chars)

def function_1b_vigenere_decrypt(ciphertext, key):
    """Vigenere decrypt. Requires key length >= 10 (checked by caller)."""
    ct = sanitize(ciphertext)
    k = sanitize(key)
    if len(k) == 0:
        raise ValueError("Vigenere key is empty after sanitization.")
    pt_chars = []
    for i, ch in enumerate(ct):
        ki = A2I[k[i % len(k)]]
        pi = (A2I[ch] - ki) % 26
        pt_chars.append(I2A[pi])
    return ''.join(pt_chars)

# ---------------------------
# Function 2-a / 2-b: Affine
# ---------------------------
def function_2a_affine_encrypt(plaintext, a, b):
    """Affine encryption: E(x) = (a*x + b) mod 26. Validates 'a' has inverse mod 26."""
    pt = sanitize(plaintext)
    if modinv(a, N) is None:
        raise ValueError(f"Invalid 'a' ({a}). Must be coprime with 26. Valid a: {VALID_A}")
    if not (0 <= b < 26):
        raise ValueError("b must be between 0 and 25 inclusive.")
    return ''.join(I2A[(a * A2I[ch] + b) % 26] for ch in pt)

def function_2b_affine_decrypt(ciphertext, a, b):
    """Affine decryption using modular inverse of a."""
    ct = sanitize(ciphertext)
    a_inv = modinv(a, N)
    if a_inv is None:
        raise ValueError(f"Invalid 'a' ({a}). Must be coprime with 26. Valid a: {VALID_A}")
    if not (0 <= b < 26):
        raise ValueError("b must be between 0 and 25 inclusive.")
    return ''.join(I2A[(a_inv * (A2I[ch] - b)) % 26] for ch in ct)

# ---------------------------
# Function 3-a: Combined Encryption (Vigenere -> Affine)
# ---------------------------
def function_3a_combined_encrypt(plaintext, vig_key, a, b):
    """
    Combined encryption:
      1) Vigenere encrypt plaintext with vig_key (vig_key length must be >= 10)
      2) Affine encrypt the resulting text with (a,b)
    """
    if len(sanitize(vig_key)) < 10:
        raise ValueError("Vigenere key must be at least 10 letters (after sanitization).")
    intermediate = function_1a_vigenere_encrypt(plaintext, vig_key)
    final = function_2a_affine_encrypt(intermediate, a, b)
    return final

# ---------------------------
# Function 3-b: Combined Decryption (Affine -> Vigenere)
# ---------------------------
def function_3b_combined_decrypt(ciphertext, vig_key, a, b):
    """
    Combined decryption:
      1) Affine decrypt ciphertext with (a,b) -> intermediate
      2) Vigenere decrypt intermediate with vig_key
    """
    if len(sanitize(vig_key)) < 10:
        raise ValueError("Vigenere key must be at least 10 letters (after sanitization).")
    intermediate = function_2b_affine_decrypt(ciphertext, a, b)
    plain = function_1b_vigenere_decrypt(intermediate, vig_key)
    return plain

# ---------------------------
# Interactive CLI
# ---------------------------
def prompt_int(msg):
    while True:
        try:
            val = int(input(msg).strip())
            return val
        except ValueError:
            print("Please enter a valid integer.")

def main_loop():
    print("=== Combined Cipher Tool ===")
    print("Modes: encrypt | decrypt | quit")
    while True:
        mode = input("\nEnter mode (encrypt/decrypt/quit): ").strip().lower()
        if mode in ('q', 'quit', 'exit'):
            print("Goodbye.")
            break
        if mode == 'encrypt':
            typ = input("Encrypt type? (vigenere/affine/combined): ").strip().lower()
            if typ == 'vigenere':
                pt = input("Plaintext: ")
                vig_key = input("Vigenere key (must be >= 10 letters): ")
                if len(sanitize(vig_key)) < 10:
                    print("ERROR: Vigenere key must be at least 10 letters. Aborting.")
                    continue
                ct = function_1a_vigenere_encrypt(pt, vig_key)
                print("Ciphertext (letters-only, uppercase):")
                print(ct)
            elif typ == 'affine':
                pt = input("Plaintext: ")
                a = prompt_int("Enter 'a' (must be coprime with 26; valid values: {}): ".format(VALID_A))
                b = prompt_int("Enter 'b' (0..25): ")
                try:
                    ct = function_2a_affine_encrypt(pt, a, b)
                    print("Ciphertext (letters-only, uppercase):")
                    print(ct)
                except Exception as e:
                    print("ERROR:", e)
            elif typ == 'combined':
                pt = input("Plaintext: ")
                vig_key = input("Vigenere key (must be >= 10 letters): ")
                if len(sanitize(vig_key)) < 10:
                    print("ERROR: Vigenere key must be at least 10 letters. Aborting.")
                    continue
                a = prompt_int("Enter affine 'a' (must be coprime with 26; valid values: {}): ".format(VALID_A))
                b = prompt_int("Enter affine 'b' (0..25): ")
                try:
                    ct = function_3a_combined_encrypt(pt, vig_key, a, b)
                    print("Combined ciphertext (letters-only, uppercase):")
                    print(ct)
                except Exception as e:
                    print("ERROR:", e)
            else:
                print("Unknown encrypt type.")
        elif mode == 'decrypt':
            typ = input("Decrypt type? (vigenere/affine/combined): ").strip().lower()
            if typ == 'vigenere':
                ct = input("Ciphertext: ")
                vig_key = input("Vigenere key (must be >= 10 letters): ")
                if len(sanitize(vig_key)) < 10:
                    print("ERROR: Vigenere key must be at least 10 letters. Aborting.")
                    continue
                pt = function_1b_vigenere_decrypt(ct, vig_key)
                print("Plaintext (letters-only, uppercase):")
                print(pt)
            elif typ == 'affine':
                ct = input("Ciphertext: ")
                a = prompt_int("Enter 'a' (must be coprime with 26; valid values: {}): ".format(VALID_A))
                b = prompt_int("Enter 'b' (0..25): ")
                try:
                    pt = function_2b_affine_decrypt(ct, a, b)
                    print("Plaintext (letters-only, uppercase):")
                    print(pt)
                except Exception as e:
                    print("ERROR:", e)
            elif typ == 'combined':
                ct = input("Combined Ciphertext: ")
                vig_key = input("Vigenere key (must be >= 10 letters): ")
                if len(sanitize(vig_key)) < 10:
                    print("ERROR: Vigenere key must be at least 10 letters. Aborting.")
                    continue
                a = prompt_int("Enter affine 'a' (must be coprime with 26; valid values: {}): ".format(VALID_A))
                b = prompt_int("Enter affine 'b' (0..25): ")
                try:
                    pt = function_3b_combined_decrypt(ct, vig_key, a, b)
                    print("Recovered plaintext (letters-only, uppercase):")
                    print(pt)
                except Exception as e:
                    print("ERROR:", e)
            else:
                print("Unknown decrypt type.")
        else:
            print("Unknown mode. Choose: encrypt / decrypt / quit")

if __name__ == "__main__":
    try:
        main_loop()
    except KeyboardInterrupt:
        print("\nInterrupted. Exiting.")
        sys.exit(0)
