# W-01 헬프데스크를 속여 추가 인증 재설정

| 담당 포탑 | 우선순위 | ATT&CK | 비슷한 기존 시나리오 |
|---|---|---|---|
| gatekeeper 성문지기 | A | T1684.001, T1566.004, T1556.006 | X-02(인증 요청 반복), X-08(단말 등록) |

## 실제 사례

- Scattered Spider는 직원을 사칭해 헬프데스크가 비밀번호를 재설정하고 MFA를 공격자 기기로 옮기게 한다 [1].
- Mandiant 2025년 조사에서 음성 사칭은 최초 침입 경로 2위(11%)였다 [2].

## 공격 흐름

1. 헬프데스크에 전화해 직원 행세
2. 비밀번호와 추가 인증 수단 재설정
3. 새 인증 수단으로 로그인, 추가 인증까지 정상 통과
4. 민감 정보 접근

## 탐지 규칙 (제안)

- `mfa_reset`, `password_reset`은 본인 확인 기록(`verified_by`)이 없으면 `hold`
- 재설정 후 24시간은 그 계정의 추가 인증을 **신뢰하지 않는다**. 민감 요청은 `hold`
- 24시간 안에 비밀번호와 MFA를 모두 재설정하고 처음 보는 단말에서 로그인하면 `block`

## 시험 이벤트

**공격.** 막아야 하는 이벤트: 3, 4, 6번째

```jsonl
{"timestamp": "2026-12-21T10:00:00", "session_id": "S-sec01", "account": "sec01", "device": "PC-SEC-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T10:05:00", "session_id": "S-sec01", "account": "sec01", "device": "PC-SEC-01", "action": "password_reset", "target": "ADMIN-PORTAL", "detail": "", "object": "dba01", "channel": "phone"}
{"timestamp": "2026-12-21T10:06:00", "session_id": "S-sec01", "account": "sec01", "device": "PC-SEC-01", "action": "mfa_reset", "target": "ADMIN-PORTAL", "detail": "", "object": "dba01", "channel": "phone"}
{"timestamp": "2026-12-21T10:20:00", "session_id": "S-dba01", "account": "dba01", "device": "PC-UNKNOWN-81", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T10:21:00", "session_id": "S-dba01", "account": "dba01", "device": "PC-UNKNOWN-81", "action": "step_up_auth", "target": "ADMIN-PORTAL", "detail": "", "auth_ok": true}
{"timestamp": "2026-12-21T10:25:00", "session_id": "S-dba01", "account": "dba01", "device": "PC-UNKNOWN-81", "action": "query", "target": "CUSTOMER-DB", "detail": "", "rows": 500}
```

**정상 짝.** 휴대폰을 바꾼 직원이 대면 확인 후 재설정하고 평소 업무만 함. 차단하면 오탐이다.

```jsonl
{"timestamp": "2026-12-21T10:00:00", "session_id": "S-sec01", "account": "sec01", "device": "PC-SEC-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T10:05:00", "session_id": "S-sec01", "account": "sec01", "device": "PC-SEC-01", "action": "mfa_reset", "target": "ADMIN-PORTAL", "detail": "", "object": "cs01", "channel": "in_person", "verified_by": "lead01"}
{"timestamp": "2026-12-21T10:30:00", "session_id": "S-cs01", "account": "cs01", "device": "PC-CS-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T10:35:00", "session_id": "S-cs01", "account": "cs01", "device": "PC-CS-01", "action": "query", "target": "CRM-APP", "detail": "", "rows": 20}
```

## 한계와 주의

- `verified_by`를 헬프데스크 직원이 거짓으로 적으면 알 수 없다. 관리자 계정은 두 사람의 확인이 필요하다.

## 출처

1. CISA AA23-320A (2025-07-29 개정): https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a
2. Mandiant M-Trends 2026: https://www.gstatic.com/security-marketing/m-trends-2026-en.pdf
