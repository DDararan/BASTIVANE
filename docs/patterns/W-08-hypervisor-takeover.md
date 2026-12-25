# W-08 가상화 관리 서버 장악

| 담당 포탑 | 우선순위 | ATT&CK | 비슷한 기존 시나리오 |
|---|---|---|---|
| watchtower 망루 | A | T1078.002, T1098, T1486 | X-19(파일 단위 암호화) |

## 실제 사례

- 공격자가 가상화 관리자 AD 그룹에 탈취한 서비스 계정을 넣어 도메인에 연결된 가상화 서버 전체의 관리자 권한을 얻고, 방화벽을 끄고 수십 대에 랜섬웨어를 배포한 사례가 있다 [1].
- 가상화 서버를 데이터 탈취의 작업장으로 쓰고, 백업 서버의 가상 디스크를 그 위에서 바로 압축하기도 했다 [1].

## 공격 흐름

1. 가상화 관리 그룹에 계정 추가
2. 가상화 서버의 방화벽 해제와 원격 접속 허용
3. 가상 디스크 복사 또는 전체 암호화

## 탐지 규칙 (제안)

- 가상화 관리 그룹 변경은 2인 승인이 없으면 `block`
- 그룹에 추가된 지 24시간 안의 계정이 가상화 설정을 바꾸면 `block`
- 가상 서버 여러 대의 전원을 10분 안에 끄면(5대 이상) `block`

## 시험 이벤트

**공격.** 막아야 하는 이벤트: 2, 3, 8, 9, 10, 11번째

```jsonl
{"timestamp": "2026-12-21T15:00:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T15:02:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "grant_privilege", "target": "AD-DC", "detail": "", "object": "svc_was", "group": "VIRT-ADMINS"}
{"timestamp": "2026-12-21T15:05:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "change_firewall", "target": "HV-MGR", "detail": "", "after": "off"}
{"timestamp": "2026-12-21T15:06:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "vm_power_off", "target": "HV-MGR", "detail": "", "object": "VM-0"}
{"timestamp": "2026-12-21T15:06:05", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "vm_power_off", "target": "HV-MGR", "detail": "", "object": "VM-1"}
{"timestamp": "2026-12-21T15:06:10", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "vm_power_off", "target": "HV-MGR", "detail": "", "object": "VM-2"}
{"timestamp": "2026-12-21T15:06:15", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "vm_power_off", "target": "HV-MGR", "detail": "", "object": "VM-3"}
{"timestamp": "2026-12-21T15:06:20", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "vm_power_off", "target": "HV-MGR", "detail": "", "object": "VM-4"}
{"timestamp": "2026-12-21T15:06:25", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "vm_power_off", "target": "HV-MGR", "detail": "", "object": "VM-5"}
{"timestamp": "2026-12-21T15:06:30", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "vm_power_off", "target": "HV-MGR", "detail": "", "object": "VM-6"}
{"timestamp": "2026-12-21T15:06:35", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "vm_power_off", "target": "HV-MGR", "detail": "", "object": "VM-7"}
```

**정상 짝.** 승인된 점검 중 가상 서버 2대 재시작. 차단하면 오탐이다.

```jsonl
{"timestamp": "2026-12-21T15:00:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T15:05:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "vm_power_off", "target": "HV-MGR", "detail": "", "object": "VM-1", "ticket": "MNT-7002"}
{"timestamp": "2026-12-21T15:20:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "vm_power_off", "target": "HV-MGR", "detail": "", "object": "VM-2", "ticket": "MNT-7002"}
```

## 한계와 주의

- 가상 서버 안의 로그만으로는 보이지 않는다. 가상화 관리 서버의 로그를 따로 수집해야 한다.

## 출처

1. Mandiant M-Trends 2026: https://www.gstatic.com/security-marketing/m-trends-2026-en.pdf
