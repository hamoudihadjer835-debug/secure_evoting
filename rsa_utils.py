# ============================================================
#  rsa_utils.py  —  RSA Implementation from scratch
#  Project: Secure E-Voting System
# ============================================================

import random
import math


def is_prime(n):
    """
    Check if a number n is prime using Miller-Rabin primality test.
    Much faster than trial division for large numbers.
    """
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False

    # Write n-1 as 2^r * d
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    # Test k times for accuracy
    k = 10
    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)

        if x == 1 or x == n - 1:
            continue

        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False

    return True


def generate_prime(bits=512):
    """
    Generate a random prime number of the given bit size.
    """
    while True:
        candidate = random.getrandbits(bits)
        candidate |= (1 << bits - 1)  # ensure correct bit length
        candidate |= 1                 # ensure it's odd
        if is_prime(candidate):
            return candidate


def gcd(a, b):
    """
    Compute the Greatest Common Divisor of a and b.
    Used to verify that e and phi(n) are coprime.
    """
    while b:
        a, b = b, a % b
    return a


def mod_inverse(e, phi):
    """
    Compute d such that (e * d) mod phi = 1.
    Uses the Extended Euclidean Algorithm.
    This gives us the private key exponent d.
    """
    if gcd(e, phi) != 1:
        raise ValueError("e and phi are not coprime")

    old_r, r = e, phi
    old_s, s = 1, 0

    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s

    if old_s < 0:
        old_s += phi

    return old_s


def generate_keypair(bits=512):
    """
    Generate a full RSA key pair.

    Returns:
        public_key  = (e, n)  -> share this with everyone
        private_key = (d, n)  -> keep this secret

    Steps:
        1. Generate two large primes p and q
        2. Compute n = p * q
        3. Compute phi = (p-1) * (q-1)
        4. Choose e coprime to phi (we use 65537)
        5. Compute d = mod_inverse(e, phi)
    """
    print("Generating RSA key pair, please wait...")

    # Step 1: generate p and q
    p = generate_prime(bits)
    q = generate_prime(bits)
    while p == q:
        q = generate_prime(bits)

    # Step 2
    n = p * q

    # Step 3
    phi = (p - 1) * (q - 1)

    # Step 4: 65537 is the standard choice — prime and fast
    e = 65537
    if gcd(e, phi) != 1:
        e = 3
        while gcd(e, phi) != 1:
            e += 2

    # Step 5
    d = mod_inverse(e, phi)

    public_key  = (e, n)
    private_key = (d, n)

    return public_key, private_key


def encrypt(message_int, public_key):
    """
    Encrypt an integer using the RSA public key.
    Formula: C = M^e mod n

    Args:
        message_int : the message as an integer
        public_key  : (e, n)
    Returns:
        ciphertext as an integer
    """
    e, n = public_key
    if message_int >= n:
        raise ValueError("Message is too large for this key size")
    return pow(message_int, e, n)


def decrypt(ciphertext, private_key):
    """
    Decrypt a ciphertext using the RSA private key.
    Formula: M = C^d mod n

    Args:
        ciphertext  : the encrypted integer
        private_key : (d, n)
    Returns:
        original message as an integer
    """
    d, n = private_key
    return pow(ciphertext, d, n)


def text_to_int(text):
    """
    Convert a string to an integer using UTF-8 encoding.
    Example: "Candidate_B" -> 1234567890...
    """
    return int.from_bytes(text.encode('utf-8'), byteorder='big')


def int_to_text(number):
    """
    Convert an integer back to a string.
    Reverse of text_to_int.
    """
    byte_length = (number.bit_length() + 7) // 8
    return number.to_bytes(byte_length, byteorder='big').decode('utf-8')


# ============================================================
#  Quick test — only runs when you execute this file directly
# ============================================================
if __name__ == "__main__":
    print("=" * 50)
    print("  RSA Self-Test")
    print("=" * 50)

    # Generate keys
    pub, priv = generate_keypair(bits=512)
    print(f"Public key  e = {pub[0]}")
    print(f"n (first 60 digits) = {str(pub[1])[:60]}...")

    # Test encrypt / decrypt
    original = "Candidate_B"
    print(f"\nOriginal message : {original}")

    msg_int   = text_to_int(original)
    encrypted = encrypt(msg_int, pub)
    decrypted = int_to_text(decrypt(encrypted, priv))

    print(f"After encrypt -> decrypt : {decrypted}")

    if original == decrypted:
        print("\n[PASS] RSA encrypt/decrypt works correctly.")
    else:
        print("\n[FAIL] Something went wrong.")

    print("=" * 50)