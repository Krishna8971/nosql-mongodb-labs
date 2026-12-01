"""Lab 8.1 - Deploy Local Replica Set (Python / Cross-Platform runner)"""

import sys, os, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pymongo import MongoClient, ReadPreference
from config.connection import banner

RS_URI = os.getenv(
    "REPLICA_SET_URI",
    "mongodb://127.0.0.1:27018,127.0.0.1:27019,127.0.0.1:27020/?replicaSet=rs0"
)

def main():
    banner("Lab 8.1: Deploy Local Replica Set")

    print("=== Step 1: Connecting to Replica Set ===")
    print(f"Connecting to: {RS_URI}")
    client = MongoClient(RS_URI, serverSelectionTimeoutMS=5000)
    client.admin.command("ping")
    print("[OK] Connected to replica set!")

    print("\n=== Step 2: Replica Set Status ===")
    status = client.admin.command("replSetGetStatus")
    print(f"Set Name: {status.get('set')}")
    for m in status.get("members", []):
        print(f"  Member: {m['name']:<22} State: {m['stateStr']:<12} Health: {m['health']}")

    print("\n=== Step 3: Write to PRIMARY ===")
    db = client["testdb"]
    col = db["testcollection"]
    col.drop()
    res = col.insert_one({"message": "Hello from replica set!", "timestamp": time.time()})
    print(f"[OK] Inserted document into PRIMARY with ID: {res.inserted_id}")

    print("\n=== Step 4: Verify Replication on SECONDARY ===")
    time.sleep(1)
    sec_client = MongoClient(RS_URI, read_preference=ReadPreference.SECONDARY_PREFERRED)
    sec_doc = sec_client["testdb"]["testcollection"].find_one({"_id": res.inserted_id})
    print(f"[OK] Read from SECONDARY: {sec_doc}")

    sec_client.close()
    client.close()
    banner("Lab 8.1 Complete")

if __name__ == "__main__":
    main()
