"""Lab 12.2 - TLS / Encryption-in-Transit (Python / Cross-Platform runner)"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config.connection import banner

def main():
    banner("Lab 12.2: TLS / Encryption-in-Transit")

    print("=== Step 1: TLS Certificate Architecture ===")
    print("  In MongoDB, TLS encryption-in-transit requires:")
    print("  1. Certificate Authority (CA): ca.crt")
    print("  2. Combined PEM file: server.key + server.crt -> mongodb.pem")
    print("  3. Configured mongod flags:")
    print("       --tlsMode requireTLS")
    print("       --tlsCertificateKeyFile mongodb.pem")
    print("       --tlsCAFile ca.crt")

    print("\n=== Step 2: Negative Testing (Plaintext Rejection) ===")
    print("  When --tlsMode requireTLS is enforced, plaintext client handshakes")
    print("  are immediately closed with network/SSL handshake errors.")

    print("\n=== Step 3: Secure PyMongo Connection String ===")
    print("  uri = 'mongodb://localhost:27100/?tls=true&tlsCAFile=ca.crt&tlsAllowInvalidHostnames=true'")
    print("  MongoClient(uri, serverSelectionTimeoutMS=5000)")

    print("\n=== Step 4: Security Best Practices ===")
    print("  - Use trusted commercial or internal enterprise CA in production.")
    print("  - Never store private keys in version control.")
    print("  - Enable certificate rotation before 365-day expiry.")
    print("  - Combine TLS (Confidentiality in transit) with RBAC (Access control).")

    print("\n[OK] Lab 12.2 complete.")
    banner("Lab 12.2 Complete")

if __name__ == "__main__":
    main()
