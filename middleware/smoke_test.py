import os
from pymongo import MongoClient

from middleware.abac_policy import build_default_restaurant_policy
from middleware.secure_collection import IntegrityTamperError, SecureMongoCollection
from middleware.tiered_crypto import TieredCryptoEngine


def main():
    client = MongoClient("mongodb://admin:admin_password_2026@localhost:27017/?authSource=admin")
    db = client["panacea_db"]
    raw_col = db["restaurants_tiered_test"]
    raw_col.drop()

    # 32-byte Master Key Encryption Key (KEK)
    kek = os.urandom(32)
    crypto = TieredCryptoEngine(master_kek=kek)
    policy = build_default_restaurant_policy()
    secure_col = SecureMongoCollection(raw_col, crypto, policy)

    # 1. Create B-Tree indexes on Tier 2 fields
    indexes = secure_col.ensure_tier2_indexes()
    print("1. Tier 2 B-Tree Indexes Created:", indexes)

    # 2. Insert sample restaurant document
    sample_doc = {
        "name": "Chinese Buffet",
        "address": "228 City Road",
        "postcode": "CF24 3JH",
        "outcode": "CF24",
        "rating": 5,
        "type_of_food": "Chinese",
        "URL": "http://www.just-eat.co.uk/restaurants-chinesebuffet-cf24/menu",
    }
    secure_col.insert_one(sample_doc)

    # Inspect raw BSON stored inside MongoDB
    raw_stored = raw_col.find_one({})
    print("\n2. Raw Document Stored in MongoDB:")
    for k, v in raw_stored.items():
        print(f"   {k}: {str(v)[:65]}")

    # 3. Query by Tier 2 deterministic token + compare ABAC views
    auditor = {"id": "auditor01", "attributes": {"role": "auditor"}}
    sales_user = {"id": "sales01", "attributes": {"department": "sales"}}
    guest_user = {"id": "guest01", "attributes": {"role": "guest"}}

    print("\n3. Authorized Auditor View (Tier 3 Decrypted):")
    print("  ", secure_col.find_one({"postcode": "CF24 3JH"}, auditor))

    print("\n4. Sales Analyst View (Tier 2 Permitted, Tier 3 Redacted):")
    print("  ", secure_col.find_one({"postcode": "CF24 3JH"}, sales_user))

    print("\n5. Guest View (Tier 1 Public Only, Tier 2 & 3 Redacted):")
    print("  ", secure_col.find_one({"type_of_food": "Chinese"}, guest_user))

    # 6. Simulate out-of-band bit-flip tamper attack directly in MongoDB
    raw_col.update_one({"_id": raw_stored["_id"]}, {"$set": {"rating": 1}})
    print("\n6. Tamper Detection Test (Modified 'rating' directly in MongoDB):")
    try:
        secure_col.find_one({"type_of_food": "Chinese"}, auditor)
    except IntegrityTamperError as e:
        print(f"   [PASS] Tamper Caught -> {e}")


if __name__ == "__main__":
    main()