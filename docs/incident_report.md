# Incident Report

## 1. 개요

- 분석 대상: `sample_access.log`
- 분석 도구: `detect_web_attack.py`
- 분석 목적: 웹 공격 의심 요청 탐지

## 2. 주요 탐지 이벤트

| 이벤트 | 판단 |
|---|---|
| SQL Injection | URL에 SQL 구문 삽입 패턴 확인 |
| XSS | URL 파라미터에 스크립트 삽입 패턴 확인 |
| Directory Traversal | 시스템 파일 접근 시도 패턴 확인 |
| Suspicious User-Agent | `curl`, `sqlmap`, `python-requests` 등 자동화 도구 흔적 |
| Repeated 404 | 동일 IP에서 존재하지 않는 경로 반복 접근 |

## 3. 분석 결론

샘플 로그에서 SQL Injection, XSS, Directory Traversal, 의심 User-Agent, 반복 404 이벤트가 확인되었다.  
상태코드 403은 차단 가능성이 있으나, 404 반복은 관리자 페이지 또는 취약 경로를 찾는 스캔 행위일 수 있으므로 동일 출발지 IP 기준 추가 로그 확인이 필요하다.

## 4. 추가 조치

- 동일 IP의 시간대별 요청량 확인
- WAF/IDS 탐지 로그와 교차 확인
- 500 오류 발생 여부 확인
- 실제 인증 성공 또는 파일 접근 성공 여부 확인
- 반복 공격 IP 차단 검토
