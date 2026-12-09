
from datetime import datetime, timezone
from uuid import uuid4


def create_incident_report(redaction_result):

    if not isinstance(redaction_result, dict):
        raise ValueError("Invalid redaction result")

    sanitized_text = redaction_result.get("sanitized_text")

    if not isinstance(sanitized_text, str):
        raise ValueError("Sanitized text is missing")

    summary = redaction_result.get("redaction_summary", {})

    if not isinstance(summary, dict):
        raise ValueError("Invalid redaction summary")

    report = {
        "report_id": str(uuid4()),

        "created_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "sanitized_logs": sanitized_text,

        "redaction_summary": summary,

        "total_unique_values": redaction_result.get(
            "total_unique_values", 0
        ),

        "status": "approved_pending_save"
    }

    return report
