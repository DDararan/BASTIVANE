# W-05 도메인 계정 데이터베이스 통째로 탈취

| 담당 포탑 | 우선순위 | ATT&CK | 비슷한 기존 시나리오 |
|---|---|---|---|
| watchtower 망루 | A | T1003.003, T1003.006 | X-09(파일의 평문 계정정보) |

## 실제 사례

- Volt Typhoon은 도메인 컨트롤러의 계정 DB(NTDS.dit)를 섀도 복사본에서 추출했다. 한 피해 기관에서는 9개월에 두 번 추출했다 [1].
- 복제 권한을 악용해 원격에서 계정 정보를 받아 가는 기법(DCSync)도 있다.

## 공격 흐름

1. 관리자 계정으로 도메인 컨트롤러 접속
2. 디스크 섀도 복사본 생성
3. 계정 DB 파일 복사 또는 복제 요청
4. 외부에서 비밀번호 해독

## 탐지 규칙 (제안)

- 도메인 컨트롤러가 아닌 장비의 `directory_replicate`는 `block`
- `shadow_copy` 뒤 30분 안에 계정 DB 파일을 복사하면 `block`
- 발생하면 해당 계정만이 아니라 **전체 관리자 비밀번호가 유출된 것**으로 보고 알림

## 시험 이벤트

**공격.** 막아야 하는 이벤트: 4번째

```jsonl
{"timestamp": "2026-12-21T11:00:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T11:05:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "remote_access", "target": "AD-DC", "detail": ""}
{"timestamp": "2026-12-21T11:06:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "shadow_copy", "target": "AD-DC", "detail": "", "object": "C:"}
{"timestamp": "2026-12-21T11:08:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "file_copy", "target": "AD-DC", "detail": "", "object": "ntds.dit", "bytes": 900000000}
```

**정상 짝.** 승인된 백업 서비스가 도메인 컨트롤러를 백업. 차단하면 오탐이다.

```jsonl
{"timestamp": "2026-12-21T02:00:00", "session_id": "S-svc_backup", "account": "svc_backup", "device": "BATCH-02", "action": "login", "target": "ADMIN-PORTAL", "detail": "", "logon_type": "service"}
{"timestamp": "2026-12-21T02:01:00", "session_id": "S-svc_backup", "account": "svc_backup", "device": "BATCH-02", "action": "shadow_copy", "target": "AD-DC", "detail": "", "object": "C:", "ticket": "STD-AD"}
{"timestamp": "2026-12-21T02:05:00", "session_id": "S-svc_backup", "account": "svc_backup", "device": "BATCH-02", "action": "backup_run", "target": "AD-DC", "detail": "", "object": "system_state", "ticket": "STD-AD"}
```

## 한계와 주의

- 예시의 `svc_backup`은 계정 자료에 AD-DC 접속과 승인을 등록하고 시험한다.

## 출처

1. CISA AA24-038A: https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a
