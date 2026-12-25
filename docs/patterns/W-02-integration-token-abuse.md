# W-02 연동 앱의 토큰으로 대량 추출하고 작업 이력 삭제

| 담당 포탑 | 우선순위 | ATT&CK | 비슷한 기존 시나리오 |
|---|---|---|---|
| gatekeeper 성문지기 | A | T1528, T1550.001 | X-04(발급 기록 없는 토큰). 여기서는 **정상 발급된** 토큰이 도난당한다 |

## 실제 사례

- 2025년 8월 UNC6395는 Salesloft Drift의 OAuth 토큰으로 Salesforce 데이터를 대량 추출했다. 8/8부터 최소 8/18까지 이어졌다 [1].
- 먼저 건수를 세는 조회(COUNT)로 규모를 파악했고, 추출한 자료에서 접속 키와 비밀번호를 찾았다. 조회 작업은 삭제했지만 로그는 남았다 [1].

## 공격 흐름

1. 연동 업체에서 토큰 탈취
2. 테이블별 건수 조회
3. 대량 추출
4. 조회 작업 이력 삭제

## 탐지 규칙 (제안)

- 연동 계정은 평소 `src_host`, `client`(프로그램 이름), 테이블을 등록하고 벗어나면 `hold`
- 여러 테이블의 건수만 연달아 조회한 뒤 대량 조회가 오면 점수 추가
- `delete_job`은 삭제로 취급해 `block`. 삭제 직전 조회와 묶어서 알림
- 사고 시 토큰 하나가 아니라 같은 연동의 토큰을 모두 폐기

## 시험 이벤트

**공격.** 막아야 하는 이벤트: 5, 6번째

```jsonl
{"timestamp": "2026-12-21T03:00:00", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "login", "target": "ADMIN-PORTAL", "detail": "", "logon_type": "service", "token_id": "T-6001"}
{"timestamp": "2026-12-21T03:01:00", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "table": "case", "query_type": "count", "client": "cli/1.0", "src_host": "EXT-GW"}
{"timestamp": "2026-12-21T03:01:10", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "table": "account", "query_type": "count", "client": "cli/1.0", "src_host": "EXT-GW"}
{"timestamp": "2026-12-21T03:01:20", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "table": "user", "query_type": "count", "client": "cli/1.0", "src_host": "EXT-GW"}
{"timestamp": "2026-12-21T03:03:00", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "query", "target": "CRM-APP", "detail": "", "rows": 10000, "table": "case", "client": "cli/1.0", "src_host": "EXT-GW"}
{"timestamp": "2026-12-21T03:10:00", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "delete_job", "target": "CRM-APP", "detail": "", "object": "JOB-1"}
```

**정상 짝.** 같은 연동 계정이 평소 프로그램으로 정기 동기화. 차단하면 오탐이다.

```jsonl
{"timestamp": "2026-12-21T03:00:00", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "login", "target": "ADMIN-PORTAL", "detail": "", "logon_type": "service", "token_id": "T-6000"}
{"timestamp": "2026-12-21T03:01:00", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "query", "target": "CRM-APP", "detail": "", "rows": 800, "table": "case", "client": "sync/2.4", "src_host": "WAS-01"}
```

## 한계와 주의

- 평소 프로그램 이름은 쉽게 위조된다. 경로, 테이블, 건수와 함께 판단한다.

## 출처

1. Google GTIG, Salesloft Drift: https://cloud.google.com/blog/topics/threat-intelligence/data-theft-salesforce-instances-via-salesloft-drift
