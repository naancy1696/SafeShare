
import re

# Patterns used to identify sensitive information.
PATTERNS = {
    "EMAIL": re.compile(
        r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",
        re.IGNORECASE
    ),

    "PHONE": re.compile(
        r"(?<!\d)(?:\+91[- ]?)?[6-9]\d{9}(?!\d)"
    ),

    "TOKEN": re.compile(
        r"\bBearer\s+[A-Za-z0-9._~+/-]+=*",
        re.IGNORECASE
    ),

    "DATABASE": re.compile(
        r"\b(?:mysql|postgres|postgresql)://[^\s]+",
        re.IGNORECASE
    )
}


def find_sensitive_data(text):
    """
    Find sensitive values in the supplied log text.

    Returns a list containing the type, value,
    and position of each detected item.
    """

    findings = []

    for category, pattern in PATTERNS.items():

        for match in pattern.finditer(text):

            findings.append({
                "type": category,
                "value": match.group(),
                "start": match.start(),
                "end": match.end()
            })

    # Prefer longer matches when patterns overlap.
    findings.sort(
        key=lambda item: (
            item["start"],
            -(item["end"] - item["start"])
        )
    )

    # Remove overlapping matches.
    filtered = []
    last_end = -1

    for item in findings:
        if item["start"] >= last_end:
            filtered.append(item)
            last_end = item["end"]

    return filtered
