
from detector import find_sensitive_data


def redact_sensitive_data(text):
    findings = find_sensitive_data(text)

    replacements = {}
    counts = {}

    # First pass: assign placeholders in the order
    # sensitive values appear in the original text.
    for item in findings:
        category = item["type"]
        value = item["value"]
        key = (category, value)

        if key not in replacements:
            counts[category] = counts.get(category, 0) + 1
            replacements[key] = f"[{category}_{counts[category]}]"

    # Second pass: replace values from right to left.
    # This prevents earlier character positions from shifting.
    redacted_text = text

    for item in reversed(findings):
        category = item["type"]
        value = item["value"]
        key = (category, value)

        placeholder = replacements[key]

        start = item["start"]
        end = item["end"]

        redacted_text = (
            redacted_text[:start]
            + placeholder
            + redacted_text[end:]
        )

    summary = {}

    for category, value in replacements:
        summary[category] = summary.get(category, 0) + 1

    return {
        "sanitized_text": redacted_text,
        "redaction_summary": summary,
        "total_unique_values": len(replacements)
    }
