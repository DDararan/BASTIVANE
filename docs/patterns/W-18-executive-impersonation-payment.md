# W-18 임원 사칭과 딥페이크로 지시한 분할 송금

| 담당 포탑 | 우선순위 | ATT&CK | 비슷한 기존 시나리오 |
|---|---|---|---|
| ledgerwatch 거래 감시 | A | T1684.001, T1657 | E-20(고객의 단일 고액 이체) |

## 실제 사례

- 2024년 Arup 직원은 가짜 재무책임자와 AI로 만든 동료들이 나온 화상회의에 속아 홍콩 계좌 5개로 약 2,500만 달러를 보냈다. 본사에 문의하고서야 사기를 알았다 [1].

## 공격 흐름

1. 임원 이름으로 '비밀 거래' 지시
2. 화상회의로 신뢰 확보
3. 정상 직원이 자기 권한으로 여러 번 송금

## 탐지 규칙 (제안)

- 신규 수취처들로 가는 송금을 **하루 합계**로 계산해 기준을 넘으면 `hold`
- '긴급', '비밀' 사유(`reason_code`)의 고액 송금은 등록된 연락처로 되묻기(`callback`) 기록이 없으면 `hold`
- 신규 수취처 3곳 이상에 같은 날 송금하면 다른 부서의 확인 필요

## 시험 이벤트

**공격.** 막아야 하는 이벤트: 4, 5, 6번째

```jsonl
{"timestamp": "2026-12-21T14:00:00", "session_id": "S-teller01", "account": "teller01", "device": "PC-TEL-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T14:05:00", "session_id": "S-teller01", "account": "teller01", "device": "PC-TEL-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 9000000, "payee": "hk-0", "payee_since": "2026-12-21", "reason_code": "confidential"}
{"timestamp": "2026-12-21T14:15:00", "session_id": "S-teller01", "account": "teller01", "device": "PC-TEL-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 9000000, "payee": "hk-1", "payee_since": "2026-12-21", "reason_code": "confidential"}
{"timestamp": "2026-12-21T14:25:00", "session_id": "S-teller01", "account": "teller01", "device": "PC-TEL-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 9000000, "payee": "hk-2", "payee_since": "2026-12-21", "reason_code": "confidential"}
{"timestamp": "2026-12-21T14:35:00", "session_id": "S-teller01", "account": "teller01", "device": "PC-TEL-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 9000000, "payee": "hk-3", "payee_since": "2026-12-21", "reason_code": "confidential"}
{"timestamp": "2026-12-21T14:45:00", "session_id": "S-teller01", "account": "teller01", "device": "PC-TEL-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 9000000, "payee": "hk-4", "payee_since": "2026-12-21", "reason_code": "confidential"}
```

**정상 짝.** 되묻기 확인을 거친 신규 거래처 송금 1건. 차단하면 오탐이다.

```jsonl
{"timestamp": "2026-12-21T14:00:00", "session_id": "S-teller01", "account": "teller01", "device": "PC-TEL-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T14:05:00", "session_id": "S-teller01", "account": "teller01", "device": "PC-TEL-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 9000000, "payee": "new-co", "payee_since": "2026-12-21", "reason_code": "invoice", "callback": "verified", "ticket": "PAY-7007"}
```

## 한계와 주의

- 침입이 없는 공격이라 계정, 단말, 시간이 모두 정상이다. 절차 통제가 핵심이고 프로그램은 절차가 빠진 것을 찾는다.

## 출처

1. CFO Dive, Arup: https://www.cfodive.com/news/scammers-siphon-25m-engineering-firm-arup-via-ai-deepfake-cfo/716501/
