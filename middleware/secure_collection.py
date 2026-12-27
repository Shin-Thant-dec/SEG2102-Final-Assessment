from typing import Any, Dict, List, Optional
from bson import ObjectId
from pymongo.collection import Collection

from middleware.abac_policy import ABACPolicyEngine, SensitivityTier
from middleware.tiered_crypto import TieredCryptoEngine


class IntegrityTamperError(Exception):
    """Raised when a document's stored '_hmac' fails verification."""


class SecureMongoCollection:
    """Client-side middleware proxy enforcing Tiered FLE, ABAC, and '_hmac' integrity."""

    def __init__(
        self,
        collection: Collection,
        crypto: TieredCryptoEngine,
        policy: ABACPolicyEngine,
    ):
        self.collection = collection
        self.crypto = crypto
        self.policy = policy

    def ensure_tier2_indexes(self) -> List[str]:
        """Creates native MongoDB B-Tree indexes on all Tier 2 deterministic token fields."""
        created = []
        for field_name, tier in self.policy.field_tiers.items():
            if tier == SensitivityTier.TIER_2_SEARCHABLE:
                idx_name = self.collection.create_index(field_name)
                created.append(idx_name)
        return created

    def prepare_document_for_storage(self, doc: Dict[str, Any]) -> Dict[str, Any]:
        """Transforms a plaintext document into its tiered-encrypted form with '_hmac'."""
        protected: Dict[str, Any] = {
            "_id": doc.get("_id") or ObjectId()
        }
        for k, v in doc.items():
            if k == "_id":
                continue

            tier = self.policy.get_tier(k)
            if tier == SensitivityTier.TIER_1_PUBLIC:
                protected[k] = v
            elif tier == SensitivityTier.TIER_2_SEARCHABLE:
                protected[k] = self.crypto.encrypt_tier2_deterministic(k, v)
            elif tier == SensitivityTier.TIER_3_CONFIDENTIAL:
                protected[k] = self.crypto.encrypt_tier3_randomized(k, v)

        protected["_hmac"] = self.crypto.compute_canonical_hmac(protected)
        return protected    

    def insert_one(self, doc: Dict[str, Any]):
        protected = self.prepare_document_for_storage(doc)
        return self.collection.insert_one(protected)

    def insert_many(self, docs: List[Dict[str, Any]]):
        protected_docs = [self.prepare_document_for_storage(d) for d in docs]
        return self.collection.insert_many(protected_docs)

    def rewrite_query_filter(self, query: Dict[str, Any]) -> Dict[str, Any]:
        """Translates Tier 2 equality predicates into deterministic HMAC-SHA256 tokens."""
        rewritten: Dict[str, Any] = {}
        for k, val in query.items():
            tier = self.policy.get_tier(k)
            if tier == SensitivityTier.TIER_2_SEARCHABLE and not isinstance(val, dict):
                rewritten[k] = self.crypto.encrypt_tier2_deterministic(k, val)
            elif tier == SensitivityTier.TIER_3_CONFIDENTIAL:
                raise ValueError(
                    f"Direct server-side predicate on Tier 3 randomized field '{k}' is disallowed."
                )
            else:
                rewritten[k] = val
        return rewritten

    def _decrypt_and_filter_doc(
        self, raw_doc: Dict[str, Any], user_context: Dict[str, Any]
    ) -> Dict[str, Any]:
        if not self.crypto.verify_canonical_hmac(raw_doc):
            raise IntegrityTamperError(
                f"Document '_hmac' verification failed for _id={raw_doc.get('_id')}!"
            )

        view: Dict[str, Any] = {}
        for k, val in raw_doc.items():
            if k == "_hmac":
                continue

            if not self.policy.evaluate(user_context, k, raw_doc):
                view[k] = "[REDACTED]"
                continue

            tier = self.policy.get_tier(k)
            if tier == SensitivityTier.TIER_3_CONFIDENTIAL:
                view[k] = self.crypto.decrypt_tier3_randomized(k, val)
            elif tier == SensitivityTier.TIER_2_SEARCHABLE:
                # Tier 2 uses one-way deterministic HMAC tokens for indexed equality matching;
                # authorized subjects receive the verified token (or paired decrypted attribute).
                view[k] = val
            else:
                view[k] = val

        return view

    def find_one(
        self, query: Dict[str, Any], user_context: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        rewritten = self.rewrite_query_filter(query)
        raw_doc = self.collection.find_one(rewritten)
        if raw_doc is None:
            return None
        return self._decrypt_and_filter_doc(raw_doc, user_context)

    def find(
        self, query: Dict[str, Any], user_context: Dict[str, Any], limit: int = 0
    ) -> List[Dict[str, Any]]:
        rewritten = self.rewrite_query_filter(query)
        cursor = self.collection.find(rewritten)
        if limit > 0:
            cursor = cursor.limit(limit)
        return [self._decrypt_and_filter_doc(doc, user_context) for doc in cursor]