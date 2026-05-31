# Detection Rules

## SQL Injection

탐지 문자열:
- `union select`
- `' or '1'='1`
- `or 1=1`
- `information_schema`
- `sleep(`
- `--`

## XSS

탐지 문자열:
- `<script`
- `%3cscript`
- `javascript:`
- `onerror=`
- `onload=`
- `alert(`

## Directory Traversal

탐지 문자열:
- `../`
- `..%2f`
- `%2e%2e%2f`
- `/etc/passwd`
- `win.ini`
- `boot.ini`

## Suspicious User-Agent

탐지 문자열:
- `sqlmap`
- `nikto`
- `nmap`
- `masscan`
- `python-requests`
- `curl`
- `wget`

## Repeated Error

- 동일 IP에서 403 또는 404 응답이 3회 이상 반복되면 의심 이벤트로 기록한다.

## 한계

- 이 프로젝트는 학습용 문자열 기반 탐지다.
- URL 인코딩 우회, 복합 공격, 정상 도구 사용과 악성 사용 구분은 추가 분석이 필요하다.
- 실제 관제에서는 WAF/IDS/SIEM/웹서버 로그를 함께 확인해야 한다.
