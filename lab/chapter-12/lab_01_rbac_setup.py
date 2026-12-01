"""Lab 12.1 - Authentication and RBAC Setup (Python / Cross-Platform runner)"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pymongo import MongoClient
from pymongo.errors import OperationFailure
from config.connection import banner

URI = os.getenv("MONGO_URI", "mongodb://localhost:27017")

def main():
    banner("Lab 12.1: Authentication & RBAC Setup")
    client = MongoClient(URI, serverSelectionTimeoutMS=5000)
    admin_db = client["admin"]

    print("=== Step 1: Create Admin User ===")
    try:
        admin_db.command("createUser", "admin", pwd="AdminPass123!", roles=[
            {"role": "userAdminAnyDatabase", "db": "admin"},
            {"role": "clusterAdmin", "db": "admin"},
            {"role": "readWriteAnyDatabase", "db": "admin"}
        ])
        print("[OK] Admin user created.")
    except OperationFailure as e:
        if "already exists" in str(e):
            print("[OK] Admin user already exists.")
        else:
            print(f"Admin creation note: {e}")

    print("\n=== Step 2: Create Application Users ===")
    # analyst user
    try:
        admin_db.command("createUser", "analyst", pwd="AnalystPass123!", roles=[
            {"role": "read", "db": "nosql_labs"},
            {"role": "read", "db": "bookstore"}
        ])
        print("[OK] Created: analyst (read-only on nosql_labs, bookstore)")
    except OperationFailure as e:
        if "already exists" in str(e):
            print("[OK] User 'analyst' already exists.")
        else:
            print(f"Note: {e}")

    # app_writer user
    try:
        admin_db.command("createUser", "app_writer", pwd="WriterPass123!", roles=[
            {"role": "readWrite", "db": "nosql_labs"}
        ])
        print("[OK] Created: app_writer (readWrite on nosql_labs)")
    except OperationFailure as e:
        if "already exists" in str(e):
            print("[OK] User 'app_writer' already exists.")
        else:
            print(f"Note: {e}")

    # custom role limitedWriter
    try:
        admin_db.command("createRole", "limitedWriter", privileges=[
            {"resource": {"db": "nosql_labs", "collection": "logs"}, "actions": ["find", "insert", "update"]},
            {"resource": {"db": "nosql_labs", "collection": ""}, "actions": ["find"]}
        ], roles=[])
        print("[OK] Created custom role: limitedWriter")
    except OperationFailure as e:
        if "already exists" in str(e):
            print("[OK] Custom role 'limitedWriter' already exists.")
        else:
            print(f"Note: {e}")

    # log_writer user
    try:
        admin_db.command("createUser", "log_writer", pwd="LogPass123!", roles=[
            {"role": "limitedWriter", "db": "admin"}
        ])
        print("[OK] Created: log_writer (custom role: insert+update on logs, read all)")
    except OperationFailure as e:
        if "already exists" in str(e):
            print("[OK] User 'log_writer' already exists.")
        else:
            print(f"Note: {e}")

    print("\n=== Step 3: RBAC Configuration Summary ===")
    users_info = admin_db.command("usersInfo")
    for u in users_info.get("users", []):
        roles_str = ", ".join([f"{r['role']}@{r['db']}" for r in u.get("roles", [])])
        print(f"  User: {u['user']:<15} Roles: {roles_str}")

    print("\n[OK] RBAC setup complete.")
    banner("Lab 12.1 Complete")

if __name__ == "__main__":
    main()
