# W-14 결제 연계 업체 계정으로 새벽 대량 이체

| 담당 포탑 | 우선순위 | ATT&CK | 비슷한 기존 시나리오 |
|---|---|---|---|
| ledgerwatch 거래 감시 | A | T1199, T1078, T1657 | E-20(고객 한 명의 이체), M-13(계약 밖 서버) |

## 실제 사례

- 2025년 6월 30일 브라질 결제 연계 업체 C&M Software를 통해 새벽에 사기 PIX 이체 수백 건이 실행됐다. 직원이 약 R$ 5,000에 계정을 팔았고, 5월에는 원격 접속용 명령도 실행했다 [1].
- 자금을 받은 회사 한 곳은 공격 19일 전에 설립됐다. 피해액은 확정되지 않았고 추정치 차이가 크다 [1].

## 공격 흐름

1. 연계 업체 직원 매수
2. 정상 계정으로 결제 메시지 생성
3. 새벽에 새로 만든 수취처로 분산 이체

## 탐지 규칙 (제안)

- 연계 업체별로 **시간대별 건수와 금액 상한**을 두고 넘으면 지급을 자동 중단(`hold`)
- 평소 거래가 없던 시간대에 신규 수취처 이체가 10분에 5건 이상이면 `block`
- 수취처의 등록일(`payee_since`)이 30일 이내면 점수 추가

## 시험 이벤트

**공격.** 막아야 하는 이벤트: 6, 7, 8, 9번째

```jsonl
{"timestamp": "2026-12-21T04:00:00", "session_id": "S-vendor01", "account": "vendor01", "device": "PC-VEN-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T04:01:00", "session_id": "S-vendor01", "account": "vendor01", "device": "PC-VEN-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 90000000, "payee": "new-0", "payee_since": "2026-12-10", "channel": "partner_api"}
{"timestamp": "2026-12-21T04:02:00", "session_id": "S-vendor01", "account": "vendor01", "device": "PC-VEN-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 90000000, "payee": "new-1", "payee_since": "2026-12-10", "channel": "partner_api"}
{"timestamp": "2026-12-21T04:03:00", "session_id": "S-vendor01", "account": "vendor01", "device": "PC-VEN-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 90000000, "payee": "new-2", "payee_since": "2026-12-10", "channel": "partner_api"}
{"timestamp": "2026-12-21T04:04:00", "session_id": "S-vendor01", "account": "vendor01", "device": "PC-VEN-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 90000000, "payee": "new-3", "payee_since": "2026-12-10", "channel": "partner_api"}
{"timestamp": "2026-12-21T04:05:00", "session_id": "S-vendor01", "account": "vendor01", "device": "PC-VEN-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 90000000, "payee": "new-4", "payee_since": "2026-12-10", "channel": "partner_api"}
{"timestamp": "2026-12-21T04:06:00", "session_id": "S-vendor01", "account": "vendor01", "device": "PC-VEN-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 90000000, "payee": "new-5", "payee_since": "2026-12-10", "channel": "partner_api"}
{"timestamp": "2026-12-21T04:07:00", "session_id": "S-vendor01", "account": "vendor01", "device": "PC-VEN-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 90000000, "payee": "new-6", "payee_since": "2026-12-10", "channel": "partner_api"}
{"timestamp": "2026-12-21T04:08:00", "session_id": "S-vendor01", "account": "vendor01", "device": "PC-VEN-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 90000000, "payee": "new-7", "payee_since": "2026-12-10", "channel": "partner_api"}
```

**정상 짝.** 연계 업체가 업무시간에 평소 수취처로 정산. 차단하면 오탐이다.

```jsonl
{"timestamp": "2026-12-21T14:00:00", "session_id": "S-vendor01", "account": "vendor01", "device": "PC-VEN-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T14:01:00", "session_id": "S-vendor01", "account": "vendor01", "device": "PC-VEN-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 20000000, "payee": "reg-0", "payee_since": "2025-01-05", "channel": "partner_api"}
{"timestamp": "2026-12-21T14:11:00", "session_id": "S-vendor01", "account": "vendor01", "device": "PC-VEN-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 20000000, "payee": "reg-1", "payee_since": "2025-01-05", "channel": "partner_api"}
{"timestamp": "2026-12-21T14:21:00", "session_id": "S-vendor01", "account": "vendor01", "device": "PC-VEN-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 20000000, "payee": "reg-2", "payee_since": "2025-01-05", "channel": "partner_api"}
{"timestamp": "2026-12-21T14:31:00", "session_id": "S-vendor01", "account": "vendor01", "device": "PC-VEN-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 20000000, "payee": "reg-3", "payee_since": "2025-01-05", "channel": "partner_api"}
```

## 한계와 주의

- 정상 계정과 정상 메시지라 인증만으로는 구분되지 않는다. 손실 상한이 마지막 방어선이다.
- 예시는 `vendor01`의 계약 범위에 `CORE-BANK`가 있다고 가정한다. 시험할 때 자료에 추가한다.

## 출처

1. LACNIC, C&M Software: https://blog.lacnic.net/en/the-perfect-storm-the-largest-cyberattack-on-brazils-financial-system/
