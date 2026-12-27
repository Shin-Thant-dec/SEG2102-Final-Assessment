from enum import IntEnum
from typing import Any, Dict, List


class SensitivityTier(IntEnum):
    TIER_1_PUBLIC = 1
    TIER_2_SEARCHABLE = 2
    TIER_3_CONFIDENTIAL = 3


class ABACPolicyEngine:
    """
    Maps document attributes to sensitivity tiers and evaluates subject attributes
    against fine-grained permit/deny ABAC rules (denials-take-precedence).
    """

    def __init__(
        self,
        field_tiers: Dict[str, SensitivityTier],
        policies: List[Dict[str, Any]],
        default_tier: SensitivityTier = SensitivityTier.TIER_1_PUBLIC,
    ):
        self.field_tiers = field_tiers
        self.policies = policies
        self.default_tier = default_tier

    def get_tier(self, field_name: str) -> SensitivityTier:
        if field_name == "_id":
            return SensitivityTier.TIER_1_PUBLIC
        return self.field_tiers.get(field_name, self.default_tier)

    def evaluate(self, user_context: Dict[str, Any], field_name: str, doc: Dict[str, Any]) -> bool:
        if field_name == "_id":
            return True

        tier = self.get_tier(field_name)
        subject_attrs = user_context.get("attributes", {})
        has_permit = tier == SensitivityTier.TIER_1_PUBLIC

        for rule in self.policies:
            target_fields = rule.get("fields", ["*"])
            if "*" not in target_fields and field_name not in target_fields:
                continue

            conditions = rule.get("subject_match", {})
            if all(subject_attrs.get(k) == v for k, v in conditions.items()):
                ctx_field = rule.get("context_match_field")
                if ctx_field and subject_attrs.get(ctx_field) != doc.get(ctx_field):
                    continue

                effect = rule.get("effect", "deny").lower()
                if effect == "deny":
                    return False
                if effect == "permit":
                    has_permit = True

        return has_permit


def build_default_restaurant_policy() -> ABACPolicyEngine:
    """Default tier classification and multi-role ABAC policy for the restaurants corpus."""
    field_tiers = {
        "type_of_food": SensitivityTier.TIER_1_PUBLIC,
        "rating": SensitivityTier.TIER_1_PUBLIC,
        "outcode": SensitivityTier.TIER_1_PUBLIC,
        "name": SensitivityTier.TIER_2_SEARCHABLE,
        "postcode": SensitivityTier.TIER_2_SEARCHABLE,
        "address": SensitivityTier.TIER_3_CONFIDENTIAL,
        "address line 2": SensitivityTier.TIER_3_CONFIDENTIAL,
        "URL": SensitivityTier.TIER_3_CONFIDENTIAL,
    }

    policies = [
        {
            "effect": "permit",
            "fields": ["*"],
            "subject_match": {"role": "auditor"},
        },
        {
            "effect": "permit",
            "fields": ["name", "postcode", "address", "address line 2", "URL"],
            "subject_match": {"role": "regional_manager"},
            "context_match_field": "outcode",
        },
        {
            "effect": "permit",
            "fields": ["name", "postcode"],
            "subject_match": {"department": "sales"},
        },
        {
            "effect": "deny",
            "fields": ["name", "postcode", "address", "address line 2", "URL"],
            "subject_match": {"role": "guest"},
        },
    ]

    return ABACPolicyEngine(field_tiers=field_tiers, policies=policies)