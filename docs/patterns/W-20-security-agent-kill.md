# W-20 취약한 드라이버와 안전모드로 보안 제품 무력화

| 담당 포탑 | 우선순위 | ATT&CK | 비슷한 기존 시나리오 |
|---|---|---|---|
| chronicler 기록관 | A | T1685, T1068, T1688 | D-16(로그 삭제), X-18(로그 누락) |

## 실제 사례

- ESET은 실제 공격에 쓰인 보안 제품 무력화 도구를 약 90개 추적했다. 그중 54개는 정상 서명된 취약 드라이버 35종을 악용한다 [1].
- 프로세스 종료, 서비스 중지 명령이나 안전모드 재부팅을 쓰기도 하고, 드라이버 없이 **보안 제품의 통신만 막는** 방식도 있다 [1].

## 공격 흐름

1. 관리자 권한 확보
2. 취약 드라이버 설치 또는 안전모드 재부팅
3. 보안 제품 중지나 통신 차단
4. 랜섬웨어 실행

## 탐지 규칙 (제안)

- 차단 목록이나 미승인 해시의 `driver_load`는 `block`
- 보안 제품은 켜져 있는데 **보고가 끊기면**(생존 신호 5분 누락) 그 단말의 민감 요청을 `hold`
- 안전모드 재부팅 설정(`boot_config`)은 승인이 없으면 `block`

## 시험 이벤트

**공격.** 막아야 하는 이벤트: 2, 3, 4번째

```jsonl
{"timestamp": "2026-12-21T19:00:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T19:02:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "driver_load", "target": "WAS-01", "detail": "", "object": "old_vendor.sys", "file_hash": "sha256:bad1", "signed": true}
{"timestamp": "2026-12-21T19:03:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "service_stop", "target": "WAS-01", "detail": "", "object": "edr_agent"}
{"timestamp": "2026-12-21T19:05:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "boot_config", "target": "WAS-01", "detail": "", "after": "safe_mode"}
```

**정상 짝.** 승인된 해시의 드라이버 업데이트. 차단하면 오탐이다.

```jsonl
{"timestamp": "2026-12-21T14:00:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T14:05:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "driver_load", "target": "WAS-01", "detail": "", "object": "nic.sys", "file_hash": "sha256:3f9a", "signed": true, "ticket": "CHG-7009"}
```

## 한계와 주의

- 서명이 정상이어도 안전하지 않다. ESET도 드라이버 차단만으로는 늦다고 본다. 그 전의 권한 상승을 함께 잡아야 한다.
- 네트워크 장애로도 생존 신호가 끊긴다. 계정 잠금이 아니라 단말 단위 보류로 처리한다.

## 출처

1. ESET, EDR killers (2026-03-19): https://www.eset.com/blog/en/research/edr-killers-explained-beyond-the-drivers
