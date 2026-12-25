# W-13 백업 연결을 끊고 백업 서버 디스크를 빼냄

| 담당 포탑 | 우선순위 | ATT&CK | 비슷한 기존 시나리오 |
|---|---|---|---|
| vaultkeeper 금고지기 | A | T1490, T1560 | X-19(백업 파일 삭제 후 암호화). 여기서는 **설정 변경**이라 삭제 로그가 없다 |

## 실제 사례

- Mandiant는 랜섬웨어 공격자의 주된 목표가 데이터 탈취에서 **복구 방해**로 옮겨갔다고 분석했다. 백업, 인증 서비스, 가상화 관리 영역을 체계적으로 노린다 [1].
- 백업 서버에서 백업 설정을 지워 가상화 환경과의 연결을 끊은 사례가 있다 [1].

## 공격 흐름

1. 백업 관리 권한 확보
2. 보존 기간 단축 또는 백업 작업 삭제
3. 백업 서버 디스크 압축, 반출
4. 원본 암호화

## 탐지 규칙 (제안)

- `change_backup_policy`로 보존 기간을 줄이거나 작업을 지우면 2인 승인이 없을 때 `block`
- 백업 작업이 예정 시각보다 24시간 넘게 성공하지 않으면 경보 (이벤트가 **없는 것**을 탐지)
- 백업 설정 변경 후 1시간 안의 가상 디스크 압축은 `block`

## 시험 이벤트

**공격.** 막아야 하는 이벤트: 2, 3, 4번째

```jsonl
{"timestamp": "2026-12-21T18:30:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T18:32:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "change_backup_policy", "target": "BACKUP-DB", "detail": "", "object": "retention_days", "before": 90, "after": 1}
{"timestamp": "2026-12-21T18:34:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "delete_backup_job", "target": "BACKUP-DB", "detail": "", "object": "JOB-ALL"}
{"timestamp": "2026-12-21T18:40:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "archive", "target": "HV-MGR", "detail": "", "object": "backup-server.vmdk", "bytes": 500000000000}
```

**정상 짝.** 승인받아 보존 기간을 늘림. 차단하면 오탐이다.

```jsonl
{"timestamp": "2026-12-21T14:00:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T14:05:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "change_backup_policy", "target": "BACKUP-DB", "detail": "", "object": "retention_days", "before": 90, "after": 120, "ticket": "CHG-7005"}
```

## 한계와 주의

- 백업 관리자 계정이 도메인과 같은 계정이면 함께 탈취된다. 계정 분리와 변경 불가 백업은 이 프로그램 밖에서 갖춰야 한다.

## 출처

1. Mandiant M-Trends 2026: https://www.gstatic.com/security-marketing/m-trends-2026-en.pdf
