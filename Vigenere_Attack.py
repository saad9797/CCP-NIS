def vigenere_decrypt_char(cipher_char, key_char):
    """Decrypt a single character using Vigenere cipher"""
    if not cipher_char.isalpha():
        return cipher_char
    
    base = ord('A') if cipher_char.isupper() else ord('a')
    cipher_val = ord(cipher_char) - base
    key_val = ord(key_char.upper()) - ord('A')
    plain_val = (cipher_val - key_val) % 26
    return chr(plain_val + base)

def vigenere_encrypt_char(plain_char, key_char):
    """Encrypt a single character using Vigenere cipher"""
    if not plain_char.isalpha():
        return plain_char
    
    base = ord('A') if plain_char.isupper() else ord('a')
    plain_val = ord(plain_char) - base
    key_val = ord(key_char.upper()) - ord('A')
    cipher_val = (plain_val + key_val) % 26
    return chr(cipher_val + base)

def recover_key_fragment(plaintext, ciphertext, start_index):
    """
    Recover a fragment of the key given plaintext and corresponding ciphertext
    Returns the key fragment
    """
    key_fragment = []
    plain_index = 0
    
    for i in range(start_index, start_index + len(plaintext)):
        if i >= len(ciphertext):
            break
            
        plain_char = plaintext[plain_index]
        cipher_char = ciphertext[i]
        
        # Only process alphabetic characters for key recovery
        if plain_char.isalpha() and cipher_char.isalpha():
            # Calculate key character: key = (cipher - plain) mod 26
            plain_val = ord(plain_char.upper()) - ord('A')
            cipher_val = ord(cipher_char.upper()) - ord('A')
            key_val = (cipher_val - plain_val) % 26
            key_char = chr(key_val + ord('A'))
            key_fragment.append(key_char)
        
        plain_index += 1
        if plain_index >= len(plaintext):
            break
    
    return ''.join(key_fragment)

def find_full_key(ciphertext, key_fragment, start_index):
    """
    Attempt to find the full key by analyzing the key fragment
    This assumes the key repeats throughout the ciphertext
    """
    # Count only alphabetic characters up to start_index
    alpha_count = sum(1 for c in ciphertext[:start_index] if c.isalpha())
    
    possible_keys = []
    
    # First, check if the fragment itself contains a repeating pattern
    # Try all possible key lengths from 1 to len(key_fragment)
    for key_len in range(1, len(key_fragment) + 1):
        potential_key = key_fragment[:key_len]
        
        # Check if this potential key, when repeated, produces the entire fragment
        repeated_key = (potential_key * ((len(key_fragment) // key_len) + 1))[:len(key_fragment)]
        
        # Adjust for the starting position in the key cycle
        key_start_position = alpha_count % key_len
        
        if key_start_position == 0:
            # Fragment starts at the beginning of a key cycle
            if repeated_key == key_fragment:
                possible_keys.append(potential_key)
        else:
            # Fragment starts in the middle of a key cycle
            # Rotate to align properly
            rotated_repeated = (repeated_key[key_start_position:] + repeated_key[:key_start_position] * 2)[:len(key_fragment)]
            if rotated_repeated == key_fragment:
                possible_keys.append(potential_key)
    
    # If no repeating pattern found, use the full fragment as the key
    if not possible_keys:
        possible_keys.append(key_fragment)
    
    # Sort by length (shortest first, as shorter keys are more likely)
    possible_keys.sort(key=len)
    
    return possible_keys

def decrypt_vigenere(ciphertext, key):
    """Decrypt the entire ciphertext using the recovered key"""
    plaintext = []
    key_index = 0
    
    for char in ciphertext:
        if char.isalpha():
            decrypted_char = vigenere_decrypt_char(char, key[key_index % len(key)])
            plaintext.append(decrypted_char)
            key_index += 1
        else:
            plaintext.append(char)
    
    return ''.join(plaintext)

def verify_decryption(plaintext, known_plaintext, start_index):
    """Verify if the known plaintext appears at the expected position"""
    plain_alpha_only = ''.join(c for c in plaintext if c.isalpha())
    known_alpha_only = ''.join(c for c in known_plaintext if c.isalpha())
    
    # Calculate the alphabetic position
    alpha_count = 0
    char_index = 0
    for i, c in enumerate(plaintext):
        if c.isalpha():
            if alpha_count == start_index:
                char_index = i
                break
            alpha_count += 1
    
    # Extract the substring at the expected position
    extract_alpha = []
    for i in range(char_index, len(plaintext)):
        if plaintext[i].isalpha():
            extract_alpha.append(plaintext[i].upper())
        if len(extract_alpha) >= len(known_alpha_only):
            break
    
    extracted = ''.join(extract_alpha)
    known_upper = known_alpha_only.upper()
    
    return extracted == known_upper

def main():
    print("=" * 60)
    print("Vigenere Cipher - Known Plaintext Attack")
    print("=" * 60)
    print()
    
    # Get ciphertext
    ciphertext = input("Enter the ciphertext: ").strip()
    if not ciphertext:
        print("Error: Ciphertext cannot be empty!")
        return
    
    print()
    
    # Get known plaintext
    known_plaintext = input("Enter the known plaintext fragment: ").strip()
    if not known_plaintext:
        print("Error: Known plaintext cannot be empty!")
        return
    
    print()
    
    # Get starting index
    try:
        start_index = int(input("Enter the index where the known plaintext starts (0-based, counting only letters): "))
        if start_index < 0:
            print("Error: Index must be non-negative!")
            return
    except ValueError:
        print("Error: Index must be a valid integer!")
        return
    
    print("\n" + "=" * 60)
    print("ANALYSIS")
    print("=" * 60)
    
    # Recover key fragment
    print(f"\n[1] Recovering key fragment from known plaintext...")
    key_fragment = recover_key_fragment(known_plaintext, ciphertext, start_index)
    print(f"    Key fragment recovered: {key_fragment}")
    print(f"    Fragment length: {len(key_fragment)}")
    
    # Find possible full keys
    print(f"\n[2] Attempting to determine full key...")
    possible_keys = find_full_key(ciphertext, key_fragment, start_index)
    
    print(f"    Testing {len(possible_keys)} possible key(s)...")
    
    # Try each possible key
    successful_key = None
    successful_plaintext = None
    
    for i, key in enumerate(possible_keys):
        plaintext = decrypt_vigenere(ciphertext, key)
        
        # Verify if this key produces the correct known plaintext
        if verify_decryption(plaintext, known_plaintext, start_index):
            successful_key = key
            successful_plaintext = plaintext
            print(f"    ✓ Key found: {key}")
            break
    
    if not successful_key:
        print("    ! Could not verify key. Showing result with most likely key:")
        successful_key = possible_keys[0]
        successful_plaintext = decrypt_vigenere(ciphertext, successful_key)
        print(f"    Best guess key: {successful_key}")
    
    # Display results
    print("\n" + "=" * 60)
    print("RESULTS")
    print("=" * 60)
    print(f"\nRecovered Key: {successful_key}")
    print(f"Key Length: {len(successful_key)}")
    print(f"\nDecrypted Plaintext:\n{successful_plaintext}")
    print("\n" + "=" * 60)

if __name__ == "__main__":
    main()