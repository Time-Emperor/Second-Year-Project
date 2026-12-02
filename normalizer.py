def format_audit_result(
    rule_id: str,
    category: str,
    severity: str,
    description: str,
    passed: bool,
    actual: str,
    expected: str,
    error: str = None,
    impact: str = "",
    remediation: str = ""
) -> dict:
    """Normalizes every audit check into a consistent dictionary schema."""
    return {
        "rule_id": rule_id,
        "category": category,
        "severity": severity,
        "description": description,
        "passed": bool(passed),
        "actual": str(actual),
        "expected": str(expected),
        "error": error,
        "impact": impact or "Security impact details are not specified for this rule.",
        "remediation": remediation or "Review system configuration and apply hardening guidance for this rule."
    }