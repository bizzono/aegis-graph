"""Multi-function Python compliance policy target for Aegis-Graph protection.

Protect directly:
  aegis protect --input examples/py_policy/policy_eval.py --output py_policy.aegis
"""


def clamp_score(raw_score: int) -> int:
    if raw_score < 0:
        return 0
    if raw_score > 10000:
        return 10000
    return raw_score


def compliance_bonus(tier: int) -> int:
    if tier >= 3:
        return 250
    if tier == 2:
        return 100
    return 0


def mix_audit_digest(value: int, tier: int) -> int:
    mixed = (value ^ (tier * 23)) + 19
    return (mixed & 1023) % 83


def evaluate_policy(base_points: int, tier: int, penalty: int) -> int:
    clamped = clamp_score(base_points - penalty)
    bonus = compliance_bonus(tier)
    subtotal = clamped + bonus
    digest = mix_audit_digest(subtotal, tier)
    return subtotal + digest
