# ============================================================
#  signature.py  —  Digital Signature using RSA + SHA-256
#  Project: Secure E-Voting System
# ============================================================

import hashlib
from rsa_utils import encrypt, decrypt


def hash_vote(encrypted_vote):
    """
    Hash an encrypted vote using SHA-256.
    Converts the ciphertext integer to bytes, hashes it,
    then converts the hash back to an integer for RSA signing.

    Args:
        encrypted_vote : the encrypted vote as an integer (C)
    Returns:
        hash_int : SHA-256 digest as an integer
    """
    # Convert the big integer to bytes
    byte_length = (encrypted_vote.bit_length() + 7) // 8
    vote_bytes  = encrypted_vote.to_bytes(byte_length, byteorder='big')

    # Apply SHA-256
    digest = hashlib.sha256(vote_bytes).digest()

    # Convert hash bytes to integer
    hash_int = int.from_bytes(digest, byteorder='big')

    return hash_int


def sign(encrypted_vote, voter_private_key):
    """
    Sign an encrypted vote with the voter's private key.

    Formula: S = Hash(C)^d mod n

    The voter hashes their encrypted vote, then encrypts
    the hash with their OWN private key. This proves the
    vote was sent by this specific voter.

    Args:
        encrypted_vote    : the encrypted vote integer (C)
        voter_private_key : (d, n) — the voter's private key
    Returns:
        signature : integer S
    """
    d, n = voter_private_key

    # Step 1: hash the encrypted vote
    hash_int = hash_vote(encrypted_vote)

    # Step 2: make sure hash fits within key size
    hash_int = hash_int % n

    # Step 3: sign = hash^d mod n  (decrypt with private key)
    signature = pow(hash_int, d, n)

    return signature


def verify(signature, encrypted_vote, voter_public_key):
    """
    Verify a voter's signature on the server side.

    The server:
        1. Recomputes Hash(C) from the received encrypted vote
        2. Decrypts the signature using the voter's PUBLIC key
        3. Checks if both hashes match

    Formula: Hash(C) == S^e mod n

    Args:
        signature        : the signature integer S
        encrypted_vote   : the encrypted vote integer C
        voter_public_key : (e, n) — the voter's public key
    Returns:
        True if signature is valid, False otherwise
    """
    e, n = voter_public_key

    # Step 1: recompute the hash from the encrypted vote
    expected_hash = hash_vote(encrypted_vote) % n

    # Step 2: recover the hash from the signature
    recovered_hash = pow(signature, e, n)

    # Step 3: compare
    return expected_hash == recovered_hash


# ============================================================
#  Quick test — only runs when you execute this file directly
# ============================================================

if __name__ == "__main__":
    from rsa_utils import generate_keypair, encrypt, text_to_int

    print("=" * 50)
    print("  Digital Signature Self-Test")
    print("=" * 50)

    # Generate server keys and voter keys
    print("\n[1] Generating keys...")
    server_pub, server_priv = generate_keypair(bits=512)
    voter_pub,  voter_priv  = generate_keypair(bits=512)

    # Encrypt a vote using server's public key
    print("\n[2] Encrypting vote...")
    vote         = "Candidate_B"
    vote_int     = text_to_int(vote)
    encrypted    = encrypt(vote_int, server_pub)
    print(f"    Vote          : {vote}")
    print(f"    Encrypted (first 40 digits): {str(encrypted)[:40]}...")

    # Sign the encrypted vote with voter's private key
    print("\n[3] Signing...")
    sig = sign(encrypted, voter_priv)
    print(f"    Signature (first 40 digits): {str(sig)[:40]}...")

    # Verify the signature with voter's public key
    print("\n[4] Verifying signature...")
    result = verify(sig, encrypted, voter_pub)

    if result:
        print("    [PASS] Signature is valid. Vote is authentic.")
    else:
        print("    [FAIL] Signature verification failed.")

    # Test with a tampered vote
    print("\n[5] Testing with a TAMPERED vote...")
    fake_vote     = text_to_int("Candidate_A")
    fake_encrypted = encrypt(fake_vote, server_pub)
    result_fake    = verify(sig, fake_encrypted, voter_pub)

    if not result_fake:
        print("    [PASS] Tampered vote correctly rejected.")
    else:
        print("    [FAIL] Tampered vote was accepted — something is wrong!")

    print("\n" + "=" * 50)