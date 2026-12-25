# W-06 업무시간에 기본 관리 도구만 쓰는 장기 잠복

| 담당 포탑 | 우선순위 | ATT&CK | 비슷한 기존 시나리오 |
|---|---|---|---|
| watchtower 망루 | A | T1078, T1047, T1059.001 | B-08, X-10(빠른 탐색). 여기서는 **느린** 탐색이다 |

## 실제 사례

- Volt Typhoon은 악성코드 대신 운영체제 기본 도구와 정상 계정을 썼고, 일부 피해 기관에 최소 5년간 머물렀다 [1].
- 탐지를 피하려고 **업무시간 외에는 훔친 계정을 쓰지 않은 것**으로 보인다. 보안 이벤트 로그를 조회해 파일로 저장하기도 했다 [1].

## 공격 흐름

1. 업무시간에 정상 관리자 계정으로 접속
2. 기본 명령으로 계정, 네트워크, 로그 조회
3. 며칠 간격으로 조금씩 이동

## 탐지 규칙 (제안)

- 시간대 규칙에 의존하지 않는다. 계정별로 **처음 쓰는 명령 종류**를 30일 창으로 기록
- 탐색 명령(계정, 네트워크, 로그, 백업 조회) 4종류 이상이 7일 안에 처음 나타나면 `auth`와 알림
- 보안 담당이 아닌 계정의 `log_export`는 `hold`

## 시험 이벤트

**공격.** 막아야 하는 이벤트: 6번째

```jsonl
{"timestamp": "2026-12-21T10:00:00", "session_id": "S-dba01", "account": "dba01", "device": "PC-DBA-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T10:05:00", "session_id": "S-dba01", "account": "dba01", "device": "PC-DBA-01", "action": "run_command", "target": "WAS-01", "detail": "", "object": "account_list", "kind": "discovery"}
{"timestamp": "2026-12-21T14:05:00", "session_id": "S-dba01", "account": "dba01", "device": "PC-DBA-01", "action": "run_command", "target": "WAS-01", "detail": "", "object": "network_config", "kind": "discovery"}
{"timestamp": "2026-12-22T10:00:00", "session_id": "S-dba01-2", "account": "dba01", "device": "PC-DBA-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-22T10:05:00", "session_id": "S-dba01-2", "account": "dba01", "device": "PC-DBA-01", "action": "run_command", "target": "WAS-02", "detail": "", "object": "backup_list", "kind": "discovery"}
{"timestamp": "2026-12-22T10:20:00", "session_id": "S-dba01-2", "account": "dba01", "device": "PC-DBA-01", "action": "log_export", "target": "WAS-02", "detail": "", "object": "security_log"}
```

**정상 짝.** 서버 운영자가 평소 쓰던 점검 명령을 실행. 차단하면 오탐이다.

```jsonl
{"timestamp": "2026-12-21T10:00:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T10:05:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "run_command", "target": "WAS-01", "detail": "", "object": "network_config", "kind": "discovery"}
{"timestamp": "2026-12-21T10:06:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "run_command", "target": "WAS-01", "detail": "", "object": "disk_usage", "kind": "routine"}
```

## 한계와 주의

- 한 이벤트로는 판단할 수 없다. 여러 날의 기록을 보관해야 하며, 약한 신호를 합치는 지휘관 판단이 필요하다.

## 출처

1. CISA AA24-038A: https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a
