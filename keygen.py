# ============================================================
#  keygen.py  —  Key Generator for all voters and the server
#  Project: Secure E-Voting System
#  Run this ONCE before the election starts.
# ============================================================

import json
import os
from rsa_utils import generate_keypair

# ============================================================
#  CONFIGURATION — edit these before running
# ============================================================

VOTERS = [
    "ali", "sara", "youcef", "amina", "khaled",
    "fatima", "omar", "lina", "bilal", "nour",
    "adam", "rania", "karim", "dina", "tariq",
    "hana", "amine", "yasmine", "sami", "layla",
    "rami", "ines", "walid", "sana", "adel",
    "meriem", "hamza", "wafa", "ziad", "asma"
]

CANDIDATES = ["Candidate_A", "Candidate_B", "Candidate_C"]

KEYS_DIR = "keys"          # folder where all key files are saved
DB_FILE  = "voters_db.json"  # stores every voter's public key

# ============================================================
#  STEP 1 — Create the keys folder if it doesn't exist
# ============================================================

def setup_directory():
    if not os.path.exists(KEYS_DIR):
        os.makedirs(KEYS_DIR)
        print(f"[+] Created folder: {KEYS_DIR}/")
    else:
        print(f"[+] Folder already exists: {KEYS_DIR}/")


# ============================================================
#  STEP 2 — Generate and save the SERVER key pair
# ============================================================

def generate_server_keys():
    print("\n[*] Generating SERVER key pair...")
    pub, priv = generate_keypair(bits=512)

    # Save server public key
    server_pub_path = os.path.join(KEYS_DIR, "server_public.json")
    with open(server_pub_path, "w") as f:
        json.dump({"e": pub[0], "n": pub[1]}, f)

    # Save server private key (keep this secret!)
    server_priv_path = os.path.join(KEYS_DIR, "server_private.json")
    with open(server_priv_path, "w") as f:
        json.dump({"d": priv[0], "n": priv[1]}, f)

    print(f"    Server public key  -> {server_pub_path}")
    print(f"    Server private key -> {server_priv_path}")

    return pub, priv


# ============================================================
#  STEP 3 — Generate a key pair for every voter
# ============================================================

def generate_voter_keys():
    print(f"\n[*] Generating key pairs for {len(VOTERS)} voters...")

    voters_db = {}  # will store { voter_id: { e, n } }

    for voter_id in VOTERS:
        print(f"    Generating keys for: {voter_id}...")
        pub, priv = generate_keypair(bits=512)

        # Save voter private key (only the voter should have this)
        voter_priv_path = os.path.join(KEYS_DIR, f"{voter_id}_private.json")
        with open(voter_priv_path, "w") as f:
            json.dump({"d": priv[0], "n": priv[1]}, f)

        # Save voter public key separately too (optional, for clarity)
        voter_pub_path = os.path.join(KEYS_DIR, f"{voter_id}_public.json")
        with open(voter_pub_path, "w") as f:
            json.dump({"e": pub[0], "n": pub[1]}, f)

        # Add voter's public key to the database
        voters_db[voter_id] = {"e": pub[0], "n": pub[1]}

    print(f"\n[+] All voter keys generated successfully.")
    return voters_db


# ============================================================
#  STEP 4 — Save the voters database (server uses this)
# ============================================================

def save_voters_db(voters_db):
    with open(DB_FILE, "w") as f:
        json.dump(voters_db, f, indent=2)
    print(f"[+] Voters database saved -> {DB_FILE}")


# ============================================================
#  STEP 5 — Save the candidates list
# ============================================================

def save_candidates():
    with open("candidates.json", "w") as f:
        json.dump(CANDIDATES, f, indent=2)
    print(f"[+] Candidates list saved -> candidates.json")


# ============================================================
#  MAIN — Run everything in order
# ============================================================

if __name__ == "__main__":
    print("=" * 55)
    print("  E-Voting Key Generator")
    print("  Run this once before the election starts.")
    print("=" * 55)

    setup_directory()
    server_pub, server_priv = generate_server_keys()
    voters_db = generate_voter_keys()
    save_voters_db(voters_db)
    save_candidates()

    print("\n" + "=" * 55)
    print("  [DONE] Key generation complete.")
    print(f"  - Server keys   : {KEYS_DIR}/server_public.json")
    print(f"                    {KEYS_DIR}/server_private.json")
    print(f"  - Voter keys    : {KEYS_DIR}/<voter_id>_private.json")
    print(f"  - Voters DB     : {DB_FILE}")
    print(f"  - Candidates    : candidates.json")
    print("=" * 55)
    print("\n  IMPORTANT:")
    print("  Give each voter ONLY their own _private.json file.")
    print("  The server needs: server_private.json + voters_db.json")