"""Lab 9.2 - Simulate a Network Partition (Python / Cross-Platform runner)"""

import sys, os, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pymongo import MongoClient
from pymongo.write_concern import WriteConcern
from config.connection import banner

RS_URI = os.getenv(
    "REPLICA_SET_URI",
    "mongodb://127.0.0.1:27018,127.0.0.1:27019,127.0.0.1:27020/?replicaSet=rs0"
)

def main():
    banner("Lab 9.2: Network Partition Simulation")

    print("Step 1: Connecting to Replica Set...")
    client = MongoClient(RS_URI, serverSelectionTimeoutMS=5000)
    db = client["partition_test"]
    col_w1 = db["test_w1"].with_options(write_concern=WriteConcern(w=1))
    col_maj = db["test_maj"].with_options(write_concern=WriteConcern(w="majority"))

    print("\nStep 2: Baseline write latency (w:1 vs w:majority)")
    start = time.perf_counter()
    for i in range(100):
        col_w1.insert_one({"x": i})
    t_w1 = (time.perf_counter() - start) * 1000
    print(f"  Baseline w:1:        {t_w1:.2f} ms for 100 inserts ({t_w1/100:.2f} ms/doc)")

    start = time.perf_counter()
    for i in range(100):
        col_maj.insert_one({"x": i})
    t_maj = (time.perf_counter() - start) * 1000
    print(f"  Baseline w:majority: {t_maj:.2f} ms for 100 inserts ({t_maj/100:.2f} ms/doc)")

    print("\nStep 3: Checking Replica Set topology and member health")
    status = client.admin.command("replSetGetStatus")
    print(f"  Replica Set: {status.get('set')}")
    for m in status.get("members", []):
        health_str = "HEALTHY" if m["health"] == 1.0 else "UNREACHABLE"
        print(f"  - {m['name']:<22} State: {m['stateStr']:<12} Health: {health_str}")

    print("\nStep 4: Availability vs. Consistency Analysis during Partition")
    print("  - With w:1 (AP focus): Primary acknowledges writes locally immediately.")
    print("  - With w:majority (CP focus): Writes require acknowledgment from a voting")
    print("    majority (2 of 3 nodes). If a network partition isolates the primary")
    print("    from the majority, w:majority writes block or raise WriteConcernError.")

    print("\n[OK] Lab 9.2 Complete.")
    banner("Lab 9.2 Summary Complete")

if __name__ == "__main__":
    main()
