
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
    ),

    "API_KEY": re.compile(
        r"\b(?:API_KEY|SECRET_KEY|ACCESS_TOKEN)\s*[:=]\s*['\"]?([A-Za-z0-9._~+/-]{8,})['\"]?",
        re.IGNORECASE
    ),

    "PASSWORD": re.compile(
        r"\b(?:PASSWORD|DB_PASSWORD)\s*[:=]\s*['\"]?([^\s'\"]+)['\"]?",
        re.IGNORECASE
    ),

    "AWS_KEY": re.compile(
        r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"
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

            # Capture only the secret value when a
            # pattern contains a capturing group.
            if match.lastindex:
                value = match.group(1)
                start, end = match.span(1)
            else:
                value = match.group()
                start, end = match.span()

            findings.append({
                "type": category,
                "value": value,
                "start": start,
                "end": end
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
