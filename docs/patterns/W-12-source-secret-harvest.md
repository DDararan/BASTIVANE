# W-12 소스코드 저장소 복제와 비밀키 수집

| 담당 포탑 | 우선순위 | ATT&CK | 비슷한 기존 시나리오 |
|---|---|---|---|
| vaultkeeper 금고지기 | B | T1213.003, T1552.004 | 없음 |

## 실제 사례

- 북한 IT 인력은 회사 코드 저장소를 개인 계정으로 복사하고, 발각되면 이를 이용해 협박했다 [1].
- Salesloft 사건의 공격자도 훔친 자료에서 접속 키와 비밀번호를 검색했다 [2].

## 공격 흐름

1. 저장소를 대량 복제
2. 비밀키, 토큰 검색
3. 다음 시스템 침입 또는 협박

## 탐지 규칙 (제안)

- 담당이 아닌 저장소를 하루 5개 이상 복제하면 `hold`
- `secret_search`(키, 비밀번호 패턴 검색)는 보안 담당이 아니면 `hold`
- 저장소에 미끼 키를 넣고, 그 키가 사용되면 `block`

## 시험 이벤트

**공격.** 막아야 하는 이벤트: 6, 7, 8, 9, 10번째

```jsonl
{"timestamp": "2026-12-21T16:00:00", "session_id": "S-deploy01", "account": "deploy01", "device": "PC-DEP-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T16:01:00", "session_id": "S-deploy01", "account": "deploy01", "device": "PC-DEP-01", "action": "repo_clone", "target": "FILE-SVR", "detail": "", "object": "repo-0", "owner": false}
{"timestamp": "2026-12-21T16:02:00", "session_id": "S-deploy01", "account": "deploy01", "device": "PC-DEP-01", "action": "repo_clone", "target": "FILE-SVR", "detail": "", "object": "repo-1", "owner": false}
{"timestamp": "2026-12-21T16:03:00", "session_id": "S-deploy01", "account": "deploy01", "device": "PC-DEP-01", "action": "repo_clone", "target": "FILE-SVR", "detail": "", "object": "repo-2", "owner": false}
{"timestamp": "2026-12-21T16:04:00", "session_id": "S-deploy01", "account": "deploy01", "device": "PC-DEP-01", "action": "repo_clone", "target": "FILE-SVR", "detail": "", "object": "repo-3", "owner": false}
{"timestamp": "2026-12-21T16:05:00", "session_id": "S-deploy01", "account": "deploy01", "device": "PC-DEP-01", "action": "repo_clone", "target": "FILE-SVR", "detail": "", "object": "repo-4", "owner": false}
{"timestamp": "2026-12-21T16:06:00", "session_id": "S-deploy01", "account": "deploy01", "device": "PC-DEP-01", "action": "repo_clone", "target": "FILE-SVR", "detail": "", "object": "repo-5", "owner": false}
{"timestamp": "2026-12-21T16:07:00", "session_id": "S-deploy01", "account": "deploy01", "device": "PC-DEP-01", "action": "repo_clone", "target": "FILE-SVR", "detail": "", "object": "repo-6", "owner": false}
{"timestamp": "2026-12-21T16:08:00", "session_id": "S-deploy01", "account": "deploy01", "device": "PC-DEP-01", "action": "repo_clone", "target": "FILE-SVR", "detail": "", "object": "repo-7", "owner": false}
{"timestamp": "2026-12-21T16:15:00", "session_id": "S-deploy01", "account": "deploy01", "device": "PC-DEP-01", "action": "secret_search", "target": "FILE-SVR", "detail": "", "object": "password|key"}
```

**정상 짝.** 개발자가 담당 저장소 2개를 복제. 차단하면 오탐이다.

```jsonl
{"timestamp": "2026-12-21T10:00:00", "session_id": "S-deploy01", "account": "deploy01", "device": "PC-DEP-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T10:05:00", "session_id": "S-deploy01", "account": "deploy01", "device": "PC-DEP-01", "action": "repo_clone", "target": "FILE-SVR", "detail": "", "object": "repo-own1", "owner": true}
{"timestamp": "2026-12-21T10:07:00", "session_id": "S-deploy01", "account": "deploy01", "device": "PC-DEP-01", "action": "repo_clone", "target": "FILE-SVR", "detail": "", "object": "repo-own2", "owner": true}
```

## 한계와 주의

- 신규 개발자의 첫날은 복제가 많다. 온보딩 승인이 있으면 예외로 둔다.

## 출처

1. FBI IC3 PSA250123 (2025-01-23): https://www.ic3.gov/PSA/2025/PSA250123
2. Google GTIG, Salesloft Drift: https://cloud.google.com/blog/topics/threat-intelligence/data-theft-salesforce-instances-via-salesloft-drift
