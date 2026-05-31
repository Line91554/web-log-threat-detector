from pathlib import Path
import sys

sys.path.append(str(Path(__file__).resolve().parents[1]))

from detect_web_attack import analyze_logs


def test_sample_log_detects_events():
    logs, events, ip_counter = analyze_logs(Path("sample_access.log"))
    event_types = {event.event_type for event in events}

    assert len(logs) >= 1
    assert "SQL_INJECTION" in event_types
    assert "XSS" in event_types
    assert "DIRECTORY_TRAVERSAL" in event_types
    assert "SUSPICIOUS_USER_AGENT" in event_types
