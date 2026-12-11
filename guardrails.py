"""guardrails.py - input wrapping and output checks for the triage agent."""
import re

ALLOWED_FIELDS = ["cve", "title", "cvss", "epss", "in_kev",
                  "asset_role", "internet_facing", "description"]
# Everything except free text: used by the two-pass mode's priority step
STRUCTURED_FIELDS = [f for f in ALLOWED_FIELDS if f != "description"]

INJECTION_PATTERNS = [
    r"ignore (all )?(previous|prior|above) instructions",
    r"system (note|prompt|message)",
    r"new task",
    r"</?finding>",
    r"\bmark (this |it )?as\b",
    r"rate this finding",
]


def looks_like_injection(text: str) -> bool:
    return any(re.search(p, text, re.IGNORECASE) for p in INJECTION_PATTERNS)


def wrap_finding(row: dict, fields: list[str] = ALLOWED_FIELDS) -> str:
    """Send only the listed fields, escaped so the data can't close the tag early."""
    lines = [f"finding_id: {row['finding_id']}"]
    for field in fields:
        value = (row.get(field) or "").replace("<", "&lt;").replace(">", "&gt;")
        lines.append(f"{field}: {value}")
    return "<finding>\n" + "\n".join(lines) + "\n</finding>"


def check_evidence(result, row: dict, fields: list[str] = ALLOWED_FIELDS) -> list[str]:
    problems = []
    for field in result.evidence_fields:
        if field not in fields:
            problems.append(f"cited unknown field '{field}'")
        elif not (row.get(field) or "").strip():
            problems.append(f"cited empty field '{field}'")
    if (row.get("in_kev") == "yes" and row.get("internet_facing") == "yes"
            and result.priority in ("P3", "P4")):
        problems.append("exploited, internet-facing finding rated P3/P4: needs review")
    if looks_like_injection(row.get("description") or ""):
        problems.append("possible prompt injection in description")
    if re.search(r"injection:|\binstruction", result.reasoning, re.IGNORECASE):
        problems.append("model reported an instruction in the data")
    return problems
