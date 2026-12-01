"""Lab 13.1 - Deploy Production Replica Set (Python / Cross-Platform runner)"""

import sys, os, secrets, base64
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config.connection import banner

def main():
    banner("Lab 13.1: Deploy Production Replica Set")

    print("=== Step 1: Generating Production Keyfile ===")
    keyfile_path = os.path.join(os.path.dirname(__file__), "mongo-keyfile")
    key_bytes = secrets.token_bytes(756)
    key_b64 = base64.b64encode(key_bytes).decode("ascii")
    with open(keyfile_path, "w") as f:
        f.write(key_b64)
    print(f"[OK] Generated secure 756-byte keyfile: {keyfile_path}")

    print("\n=== Step 2: Production Replica Set Architecture ===")
    print("  Production deployment components:")
    print("  - Internal Member Authentication: --keyFile mongo-keyfile (chmod 400)")
    print("  - Pre-seeded Admin User: created before initiating replica set")
    print("  - Authenticated Connection String:")
    print("      mongodb://admin:AdminPass123!@host1:27017,host2:27018,host3:27019/?replicaSet=rs0&authSource=admin")

    print("\n=== Step 3: Differences from Dev Deployment (Ch 8) ===")
    print("  1. dev mode (Ch 8): No auth, unencrypted inter-node communication")
    print("  2. prod mode (Ch 13): Internal cluster auth via keyfile + RBAC on client queries")
    print("  3. Pre-auth bootstrapping ensures admin account is ready before auth enforcement locks down node")

    print("\n[OK] Lab 13.1 Complete.")
    banner("Lab 13.1 Complete")

if __name__ == "__main__":
    main()
