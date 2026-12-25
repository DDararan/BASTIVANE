# W-22 침입 직후 다른 공격 조직에 인계

| 담당 포탑 | 우선순위 | ATT&CK | 비슷한 기존 시나리오 |
|---|---|---|---|
| gatekeeper 성문지기 | A | T1078, T1021 | A-05(동시 세션) |

## 실제 사례

- Mandiant 조사에서 최초 침입부터 두 번째 조직이 접근할 때까지의 시간은 중앙값 **22초**였다. 2022년에는 8시간이 넘었다 [1].
- 침입부터 탐지까지 걸린 기간의 중앙값은 14일이다 [1]. 사람이 천천히 검토하면 인계가 이미 끝난 뒤다.

## 공격 흐름

1. 약한 경고 하나로 끝나는 최초 침입
2. 몇 초 만에 다른 단말, 다른 도구로 접속
3. 곧바로 내부 이동

## 탐지 규칙 (제안)

- 낮은 등급의 경고라도 같은 계정이 **10분 안에 다른 단말이나 도구**로 접속하면 등급을 올려 `hold`
- 사람의 검토를 기다리지 않고 세션을 먼저 격리한다. 되돌릴 수 있는 조치(세션 종료, 재인증)부터 자동화
- 앞 세션의 위험 점수를 같은 계정의 새 세션에 이어 붙임

## 시험 이벤트

**공격.** 막아야 하는 이벤트: 3, 4번째

```jsonl
{"timestamp": "2026-12-21T10:00:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "login", "target": "ADMIN-PORTAL", "detail": "", "client": "browser"}
{"timestamp": "2026-12-21T10:00:05", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "file_read", "target": "FILE-SVR", "detail": "", "object": "invoice.js", "origin": "download"}
{"timestamp": "2026-12-21T10:00:27", "session_id": "S-cs02-b", "account": "cs02", "device": "PC-UNKNOWN-90", "action": "login", "target": "ADMIN-PORTAL", "detail": "", "client": "cli"}
{"timestamp": "2026-12-21T10:00:40", "session_id": "S-cs02-b", "account": "cs02", "device": "PC-UNKNOWN-90", "action": "remote_access", "target": "WAS-01", "detail": ""}
```

**정상 짝.** 직원이 PC를 재시작하고 같은 단말로 다시 로그인. 차단하면 오탐이다.

```jsonl
{"timestamp": "2026-12-21T10:00:00", "session_id": "S-cs01", "account": "cs01", "device": "PC-CS-01", "action": "login", "target": "ADMIN-PORTAL", "detail": "", "client": "browser"}
{"timestamp": "2026-12-21T10:03:00", "session_id": "S-cs01", "account": "cs01", "device": "PC-CS-01", "action": "logout", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T10:06:00", "session_id": "S-cs01-b", "account": "cs01", "device": "PC-CS-01", "action": "login", "target": "ADMIN-PORTAL", "detail": "", "client": "browser"}
{"timestamp": "2026-12-21T10:08:00", "session_id": "S-cs01-b", "account": "cs01", "device": "PC-CS-01", "action": "query", "target": "CRM-APP", "detail": "", "rows": 15}
```

## 한계와 주의

- 인계 자체는 로그에 남지 않는다. 같은 계정의 급격한 환경 변화로 추정한다.
- 자동 격리가 늘면 오탐 피해도 커진다. 계정 잠금은 확인 뒤에 한다.

## 출처

1. Mandiant M-Trends 2026: https://www.gstatic.com/security-marketing/m-trends-2026-en.pdf
