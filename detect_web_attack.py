#!/usr/bin/env python3
"""
Web Log Threat Detector

학습용 웹서버 access.log 분석 스크립트입니다.
샘플 로그에서 SQL Injection, XSS, Directory Traversal, 반복 오류 응답,
의심 User-Agent를 탐지하고 CSV로 저장합니다.

실제 운영 로그를 사용할 경우 개인정보, 서버 IP, 토큰, 쿠키 등 민감정보를 제거해야 합니다.
"""

from __future__ import annotations

import argparse
import csv
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List


LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<url>\S+) (?P<protocol>[^"]+)" '
    r'(?P<status>\d{3}) (?P<size>\S+) '
    r'"(?P<referer>[^"]*)" "(?P<user_agent>[^"]*)"'
)

DETECTION_RULES = {
    "SQL_INJECTION": [
        r"union\s+select",
        r"'\s*or\s*'1'\s*=\s*'1",
        r"or\s+1=1",
        r"information_schema",
        r"sleep\s*\(",
        r"--",
    ],
    "XSS": [
        r"<script",
        r"%3cscript",
        r"javascript:",
        r"onerror\s*=",
        r"onload\s*=",
        r"alert\s*\(",
    ],
    "DIRECTORY_TRAVERSAL": [
        r"\.\./",
        r"\.\.%2f",
        r"%2e%2e%2f",
        r"/etc/passwd",
        r"win\.ini",
        r"boot\.ini",
    ],
}

SUSPICIOUS_USER_AGENTS = [
    "sqlmap",
    "nikto",
    "nmap",
    "masscan",
    "python-requests",
    "curl",
    "wget",
]


@dataclass
class ParsedLog:
    ip: str
    time: str
    method: str
    url: str
    protocol: str
    status: int
    size: str
    referer: str
    user_agent: str
    raw: str


@dataclass
class DetectionEvent:
    severity: str
    event_type: str
    ip: str
    time: str
    method: str
    url: str
    status: int
    user_agent: str
    reason: str


def parse_log_line(line: str) -> ParsedLog | None:
    match = LOG_PATTERN.match(line.strip())
    if not match:
        return None

    data = match.groupdict()
    return ParsedLog(
        ip=data["ip"],
        time=data["time"],
        method=data["method"],
        url=data["url"],
        protocol=data["protocol"],
        status=int(data["status"]),
        size=data["size"],
        referer=data["referer"],
        user_agent=data["user_agent"],
        raw=line.strip(),
    )


def detect_pattern(log: ParsedLog) -> List[DetectionEvent]:
    events: List[DetectionEvent] = []
    target = f"{log.url} {log.user_agent}".lower()

    for rule_name, patterns in DETECTION_RULES.items():
        for pattern in patterns:
            if re.search(pattern, target, re.IGNORECASE):
                events.append(
                    DetectionEvent(
                        severity="HIGH" if rule_name in {"SQL_INJECTION", "DIRECTORY_TRAVERSAL"} else "MEDIUM",
                        event_type=rule_name,
                        ip=log.ip,
                        time=log.time,
                        method=log.method,
                        url=log.url,
                        status=log.status,
                        user_agent=log.user_agent,
                        reason=f"Matched pattern: {pattern}",
                    )
                )
                break

    ua_lower = log.user_agent.lower()
    for ua in SUSPICIOUS_USER_AGENTS:
        if ua in ua_lower:
            events.append(
                DetectionEvent(
                    severity="MEDIUM",
                    event_type="SUSPICIOUS_USER_AGENT",
                    ip=log.ip,
                    time=log.time,
                    method=log.method,
                    url=log.url,
                    status=log.status,
                    user_agent=log.user_agent,
                    reason=f"Suspicious User-Agent: {ua}",
                )
            )
            break

    return events


def detect_repeated_errors(logs: Iterable[ParsedLog], threshold: int = 3) -> List[DetectionEvent]:
    error_counter: dict[tuple[str, int], int] = Counter(
        (log.ip, log.status) for log in logs if log.status in {403, 404}
    )

    events: List[DetectionEvent] = []
    for (ip, status), count in error_counter.items():
        if count >= threshold:
            events.append(
                DetectionEvent(
                    severity="MEDIUM",
                    event_type=f"REPEATED_{status}",
                    ip=ip,
                    time="-",
                    method="-",
                    url="-",
                    status=status,
                    user_agent="-",
                    reason=f"{status} response repeated {count} times from same IP",
                )
            )
    return events


def analyze_logs(input_path: Path) -> tuple[list[ParsedLog], list[DetectionEvent], Counter]:
    logs: list[ParsedLog] = []

    for line in input_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        parsed = parse_log_line(line)
        if parsed:
            logs.append(parsed)

    events: list[DetectionEvent] = []
    for log in logs:
        events.extend(detect_pattern(log))

    events.extend(detect_repeated_errors(logs))

    ip_counter = Counter(log.ip for log in logs)
    return logs, events, ip_counter


def write_events_csv(events: list[DetectionEvent], output_path: Path) -> None:
    fieldnames = [
        "severity",
        "event_type",
        "ip",
        "time",
        "method",
        "url",
        "status",
        "user_agent",
        "reason",
    ]

    with output_path.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for event in events:
            writer.writerow(
                {
                    "severity": event.severity,
                    "event_type": event.event_type,
                    "ip": event.ip,
                    "time": event.time,
                    "method": event.method,
                    "url": event.url,
                    "status": event.status,
                    "user_agent": event.user_agent,
                    "reason": event.reason,
                }
            )


def print_summary(logs: list[ParsedLog], events: list[DetectionEvent], ip_counter: Counter) -> None:
    print(f"총 로그 수: {len(logs)}")
    print(f"탐지 이벤트 수: {len(events)}")
    print("\n요청 IP Top 10")
    for ip, count in ip_counter.most_common(10):
        print(f"- {ip}: {count}")

    if events:
        print("\n탐지 이벤트 요약")
        event_counter = Counter(event.event_type for event in events)
        for event_type, count in event_counter.most_common():
            print(f"- {event_type}: {count}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze web access logs for suspicious patterns.")
    parser.add_argument("--input", required=True, help="Path to access.log")
    parser.add_argument("--output", default="result.csv", help="Path to output CSV")
    args = parser.parse_args()

    input_path = Path(args.input)
    output_path = Path(args.output)

    if not input_path.exists():
        print(f"입력 파일을 찾을 수 없습니다: {input_path}")
        return 1

    logs, events, ip_counter = analyze_logs(input_path)
    write_events_csv(events, output_path)
    print_summary(logs, events, ip_counter)
    print(f"\n분석 완료: {output_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
