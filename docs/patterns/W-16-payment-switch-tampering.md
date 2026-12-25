# W-16 결제 스위치의 거절을 승인으로 변조

| 담당 포탑 | 우선순위 | ATT&CK | 비슷한 기존 시나리오 |
|---|---|---|---|
| ledgerwatch 거래 감시 | B | T1565.002, T1055 | 없음 |

## 실제 사례

- FASTCash 공격은 은행 결제 스위치 서버의 실행 중인 프로세스에 코드를 주입해 특정 카드에 거짓 승인을 보냈다. 2017년 한 사건에서는 30개국 이상에서 동시에 현금이 인출됐다 [1].
- 당시 확인된 피해 스위치는 모두 **지원이 끝난 IBM AIX**였다 [1]. 이 프로젝트의 AIX 배포 대상과 관련이 있다.

## 공격 흐름

1. 정상 계정으로 스위치 서버 접근
2. 결제 프로세스에 코드 주입
3. 잔액 부족 카드에 승인 응답
4. 여러 나라에서 동시 인출

## 탐지 규칙 (제안)

- 스위치의 승인 응답과 **원장의 잔액 판정**을 대조. 불일치 1건이면 `block`, 카드 정지
- 스위치 서버에서 승인되지 않은 라이브러리 적재나 프로세스 주입은 `block`
- 같은 카드가 10분 안에 2개국 이상에서 인출하면 `block`

## 시험 이벤트

**공격.** 막아야 하는 이벤트: 3, 4번째

```jsonl
{"timestamp": "2026-12-21T01:00:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T01:02:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "remote_access", "target": "PAY-SWITCH", "detail": ""}
{"timestamp": "2026-12-21T01:05:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "library_load", "target": "PAY-SWITCH", "detail": "", "object": "/tmp/m.so", "into": "switch_process"}
{"timestamp": "2026-12-21T01:10:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "card_authorize", "target": "PAY-SWITCH", "detail": "", "object": "CARD-1", "switch_result": "approved", "ledger_result": "insufficient_funds", "amount": 700000}
```

**정상 짝.** 승인된 패치로 라이브러리 교체, 응답과 원장이 일치. 차단하면 오탐이다.

```jsonl
{"timestamp": "2026-12-21T22:00:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T22:05:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "library_load", "target": "PAY-SWITCH", "detail": "", "object": "/opt/switch/lib2.so", "into": "switch_process", "file_hash": "sha256:3f9a", "ticket": "CHG-7006"}
{"timestamp": "2026-12-21T22:10:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "card_authorize", "target": "PAY-SWITCH", "detail": "", "object": "CARD-2", "switch_result": "approved", "ledger_result": "approved", "amount": 50000}
```

## 한계와 주의

- 스위치 서버의 자체 로그는 믿을 수 없다. 원장 쪽 기록을 기준으로 삼는다.
- 예시의 `card_authorize`는 사람의 행위가 아니다. 시스템 계정으로 바꿔 시험한다.

## 출처

1. CISA TA18-275A, FASTCash: https://www.cisa.gov/ncas/alerts/TA18-275A
