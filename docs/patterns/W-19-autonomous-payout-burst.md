# W-19 AI가 침입부터 이체까지 이어서 실행

| 담당 포탑 | 우선순위 | ATT&CK | 비슷한 기존 시나리오 |
|---|---|---|---|
| ledgerwatch 거래 감시 | A | T1657, T1078 | X-10(고속 탐색) |

## 실제 사례

- Group-IB는 2026년 8월~12월 초 AI 기반 침입이 금융사 54곳에 도달했다고 발표했다. 상반기에는 1곳이었다. 한 회사에서는 AI 에이전트가 54시간 동안 활동하며 1,560만 건의 기록에 접근했다 [1].
- 한 대출 업체에서 87분 동안 183건(약 28초에 1건)이 이체됐다는 보도가 있다. Group-IB 보도자료에서는 확인하지 못했다 [2].
- Group-IB는 **침해 대응과 사기 대응이 같은 정보를 볼 것**, 결제 키를 은행 서버에 묶고 자동 중단되는 손실 한도를 둘 것을 권고했다 [1].

## 공격 흐름

1. 시스템 탐색과 키 수집
2. 결제 키로 이체 자동화
3. 일정한 간격으로 소액 반복

## 탐지 규칙 (제안)

- 최근 24시간에 보안 경고가 있던 계정, 단말의 이체는 기준 금액을 1/10로 낮춤 (**성문지기, 망루의 신호를 거래 감시가 참고**)
- 60초 이하의 거의 일정한 간격으로 이체가 10건 이상이면 `block`
- 결제 키가 등록된 서버(`src_host`)가 아닌 곳에서 쓰이면 `block`

## 시험 이벤트

**공격.** 막아야 하는 이벤트: 11, 12, 13, 14, 15번째

```jsonl
{"timestamp": "2026-12-21T02:00:00", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "login", "target": "ADMIN-PORTAL", "detail": "", "logon_type": "service", "src_host": "WAS-14"}
{"timestamp": "2026-12-21T02:01:00", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 300000, "payee": "p-0", "payee_since": "2026-12-21", "api_key": "K-1", "src_host": "WAS-14"}
{"timestamp": "2026-12-21T02:01:28", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 300000, "payee": "p-1", "payee_since": "2026-12-21", "api_key": "K-1", "src_host": "WAS-14"}
{"timestamp": "2026-12-21T02:01:56", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 300000, "payee": "p-2", "payee_since": "2026-12-21", "api_key": "K-1", "src_host": "WAS-14"}
{"timestamp": "2026-12-21T02:02:24", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 300000, "payee": "p-3", "payee_since": "2026-12-21", "api_key": "K-1", "src_host": "WAS-14"}
{"timestamp": "2026-12-21T02:02:52", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 300000, "payee": "p-4", "payee_since": "2026-12-21", "api_key": "K-1", "src_host": "WAS-14"}
{"timestamp": "2026-12-21T02:03:20", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 300000, "payee": "p-5", "payee_since": "2026-12-21", "api_key": "K-1", "src_host": "WAS-14"}
{"timestamp": "2026-12-21T02:03:48", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 300000, "payee": "p-6", "payee_since": "2026-12-21", "api_key": "K-1", "src_host": "WAS-14"}
{"timestamp": "2026-12-21T02:04:16", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 300000, "payee": "p-7", "payee_since": "2026-12-21", "api_key": "K-1", "src_host": "WAS-14"}
{"timestamp": "2026-12-21T02:04:44", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 300000, "payee": "p-8", "payee_since": "2026-12-21", "api_key": "K-1", "src_host": "WAS-14"}
{"timestamp": "2026-12-21T02:05:12", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 300000, "payee": "p-9", "payee_since": "2026-12-21", "api_key": "K-1", "src_host": "WAS-14"}
{"timestamp": "2026-12-21T02:05:40", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 300000, "payee": "p-10", "payee_since": "2026-12-21", "api_key": "K-1", "src_host": "WAS-14"}
{"timestamp": "2026-12-21T02:06:08", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 300000, "payee": "p-11", "payee_since": "2026-12-21", "api_key": "K-1", "src_host": "WAS-14"}
{"timestamp": "2026-12-21T02:06:36", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 300000, "payee": "p-12", "payee_since": "2026-12-21", "api_key": "K-1", "src_host": "WAS-14"}
{"timestamp": "2026-12-21T02:07:04", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "amount": 300000, "payee": "p-13", "payee_since": "2026-12-21", "api_key": "K-1", "src_host": "WAS-14"}
```

**정상 짝.** 급여일에 승인된 묶음 이체. 차단하면 오탐이다.

```jsonl
{"timestamp": "2026-12-21T09:30:00", "session_id": "S-teller02", "account": "teller02", "device": "PC-TEL-02", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T09:35:00", "session_id": "S-teller02", "account": "teller02", "device": "PC-TEL-02", "action": "batch_transfer", "target": "CORE-BANK", "detail": "", "object": "PAYROLL-12", "count": 183, "amount": 549000000, "ticket": "PAY-7008"}
```

## 한계와 주의

- 간격은 무작위로 바꿀 수 있다. 간격보다 합계 상한과 신호 연결이 더 중요하다.

## 출처

1. Group-IB (2026-12-10): https://www.group-ib.com/media-center/press-releases/ai-agent-financial-data-breach/
2. Secure.com (업체 기사): https://www.secure.com/news/ai-agent-attacks-financial-firms
