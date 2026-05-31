# Web Log Threat Detector

Python 기반 웹서버 access.log 분석 미니 프로젝트입니다.  
보안관제/SOC 업무에서 자주 보는 웹 공격 의심 이벤트를 샘플 로그 기준으로 탐지합니다.

## 프로젝트 목표

- access.log에서 공격 의심 요청을 추출한다.
- SQL Injection, XSS, Directory Traversal, 반복 오류 응답, 의심 User-Agent를 탐지한다.
- 분석 결과를 CSV 파일로 저장한다.
- 탐지 결과를 기반으로 사고 보고서를 작성한다.

## 탐지 기능

| 기능 | 설명 |
|---|---|
| SQL Injection 탐지 | `UNION SELECT`, `' OR '1'='1`, `information_schema` 등 |
| XSS 탐지 | `<script>`, `javascript:`, `onerror=` 등 |
| Directory Traversal 탐지 | `../`, `/etc/passwd`, `win.ini` 등 |
| 403/404 반복 탐지 | 같은 IP에서 오류 응답이 반복되는지 확인 |
| 의심 User-Agent 탐지 | `sqlmap`, `nikto`, `curl`, `python-requests` 등 |
| IP Top 10 | 요청이 많은 IP 집계 |

## 실행 방법

```bash
python detect_web_attack.py --input sample_access.log --output result.csv
```

## 결과 예시

```text
분석 완료: result.csv
총 로그 수: 12
탐지 이벤트 수: 8
```

## 파일 구조

```text
web-log-threat-detector/
├─ README.md
├─ detect_web_attack.py
├─ sample_access.log
├─ result.csv
├─ requirements.txt
├─ docs/
│  ├─ detection_rules.md
│  └─ incident_report.md
└─ tests/
   └─ test_sample_log.py
```

## 포트폴리오 설명 문장

웹서버 access.log를 Python으로 분석하여 SQL Injection, XSS, Directory Traversal 의심 요청과 반복 오류 응답 IP를 추출하는 스크립트를 제작했습니다. 출발지 IP, 요청 URL, 상태코드, User-Agent를 함께 확인하여 보안관제 이벤트 분석 흐름에 맞게 정리했습니다.

## 주의

이 저장소의 로그는 모두 학습용 샘플입니다. 실제 회사 로그, 실제 고객 정보, 실제 서버 IP, API Key, Secret Key는 절대 업로드하지 않습니다.
