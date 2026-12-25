# W-11 매수된 상담원의 장기 소량 유출

| 담당 포탑 | 우선순위 | ATT&CK | 비슷한 기존 시나리오 |
|---|---|---|---|
| vaultkeeper 금고지기 | A | T1213, T1078 | M-11(USB 반출이 있는 내부자). 여기서는 반출 로그가 없다 |

## 실제 사례

- Coinbase 공격자는 2024년 12월부터 외주 상담원에게 1인당 최대 2,500달러를 주고 고객정보를 복사하게 했다. 약 7만 명의 정보가 나갔고, 2025년 5월 협박 메일을 받았다 [1].

## 공격 흐름

1. 상담원 매수
2. 평소 권한과 시간 안에서 조금씩 조회
3. 화면 촬영 등 시스템 밖의 방법으로 전달

## 탐지 규칙 (제안)

- 조회한 고객과 **상담 접수 기록**(`case_id`)을 대조. 접수 없는 조회 비율이 30%를 넘고 하루 10건 이상이면 `hold`
- 같은 업무 동료의 중앙값 대비 3배 이상 조회가 5일 이어지면 알림
- 여러 상담원이 같은 고객을 접수 없이 조회하면 점수 추가

## 시험 이벤트

**공격.** 막아야 하는 이벤트: 12, 13, 14, 15번째

```jsonl
{"timestamp": "2026-12-21T10:00:00", "session_id": "S-cs01", "account": "cs01", "device": "PC-CS-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T10:05:00", "session_id": "S-cs01", "account": "cs01", "device": "PC-CS-01", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-200", "case_id": ""}
{"timestamp": "2026-12-21T10:08:00", "session_id": "S-cs01", "account": "cs01", "device": "PC-CS-01", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-201", "case_id": ""}
{"timestamp": "2026-12-21T10:11:00", "session_id": "S-cs01", "account": "cs01", "device": "PC-CS-01", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-202", "case_id": ""}
{"timestamp": "2026-12-21T10:14:00", "session_id": "S-cs01", "account": "cs01", "device": "PC-CS-01", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-203", "case_id": ""}
{"timestamp": "2026-12-21T10:17:00", "session_id": "S-cs01", "account": "cs01", "device": "PC-CS-01", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-204", "case_id": ""}
{"timestamp": "2026-12-21T10:20:00", "session_id": "S-cs01", "account": "cs01", "device": "PC-CS-01", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-205", "case_id": ""}
{"timestamp": "2026-12-21T10:23:00", "session_id": "S-cs01", "account": "cs01", "device": "PC-CS-01", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-206", "case_id": ""}
{"timestamp": "2026-12-21T10:26:00", "session_id": "S-cs01", "account": "cs01", "device": "PC-CS-01", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-207", "case_id": ""}
{"timestamp": "2026-12-21T10:29:00", "session_id": "S-cs01", "account": "cs01", "device": "PC-CS-01", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-208", "case_id": ""}
{"timestamp": "2026-12-21T10:32:00", "session_id": "S-cs01", "account": "cs01", "device": "PC-CS-01", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-209", "case_id": ""}
{"timestamp": "2026-12-21T10:35:00", "session_id": "S-cs01", "account": "cs01", "device": "PC-CS-01", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-210", "case_id": ""}
{"timestamp": "2026-12-21T10:38:00", "session_id": "S-cs01", "account": "cs01", "device": "PC-CS-01", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-211", "case_id": ""}
{"timestamp": "2026-12-21T10:41:00", "session_id": "S-cs01", "account": "cs01", "device": "PC-CS-01", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-212", "case_id": ""}
{"timestamp": "2026-12-21T10:44:00", "session_id": "S-cs01", "account": "cs01", "device": "PC-CS-01", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-213", "case_id": ""}
```

**정상 짝.** 전화 상담을 처리하며 같은 횟수로 조회. 차단하면 오탐이다.

```jsonl
{"timestamp": "2026-12-21T10:00:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T10:05:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-300", "case_id": "CASE-0"}
{"timestamp": "2026-12-21T10:08:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-301", "case_id": "CASE-1"}
{"timestamp": "2026-12-21T10:11:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-302", "case_id": "CASE-2"}
{"timestamp": "2026-12-21T10:14:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-303", "case_id": "CASE-3"}
{"timestamp": "2026-12-21T10:17:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-304", "case_id": "CASE-4"}
{"timestamp": "2026-12-21T10:20:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-305", "case_id": "CASE-5"}
{"timestamp": "2026-12-21T10:23:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-306", "case_id": "CASE-6"}
{"timestamp": "2026-12-21T10:26:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-307", "case_id": "CASE-7"}
{"timestamp": "2026-12-21T10:29:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-308", "case_id": "CASE-8"}
{"timestamp": "2026-12-21T10:32:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-309", "case_id": "CASE-9"}
{"timestamp": "2026-12-21T10:35:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-310", "case_id": "CASE-10"}
{"timestamp": "2026-12-21T10:38:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-311", "case_id": "CASE-11"}
{"timestamp": "2026-12-21T10:41:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-312", "case_id": "CASE-12"}
{"timestamp": "2026-12-21T10:44:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "query", "target": "CRM-APP", "detail": "", "rows": 1, "customer": "R-313", "case_id": "CASE-13"}
```

## 한계와 주의

- 조회량은 정상 범위라서 건수 상한으로는 못 잡는다. 상담 접수 시스템과 연결해야 효과가 있다.
- 휴대폰 촬영은 로그로 볼 수 없다.

## 출처

1. CSO, Coinbase: https://www.csoonline.com/article/4042522/behind-the-coinbase-breach-bribery-is-an-emerging-enterprise-threat.html
