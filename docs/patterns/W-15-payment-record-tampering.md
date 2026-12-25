# W-15 송금 기록과 확인서를 지워 은폐

| 담당 포탑 | 우선순위 | ATT&CK | 비슷한 기존 시나리오 |
|---|---|---|---|
| ledgerwatch 거래 감시 | A | T1565.001, T1070 | D-16(접속 로그 삭제), X-20(한도 변경) |

## 실제 사례

- 2016년 방글라데시 중앙은행 사건에서 공격자는 SWIFT 단말의 데이터베이스를 바꿔 송금 기록을 지우고, 들어오는 확인 메시지를 가로채고, 잔액 기록과 **종이 출력까지** 조작했다. 약 8,100만 달러가 유출됐다 [1].

## 공격 흐름

1. 결제 서버 침투
2. 사기 송금
3. 로컬 기록 삭제, 확인서 출력 조작
4. 발견 지연

## 탐지 규칙 (제안)

- 같은 거래를 **서로 다른 세 곳**(업무 DB, 전송 기록, 상대 은행 확인)에서 대조. 한 곳에만 없으면 `block`과 즉시 알림
- 결제 서버의 거래 기록 직접 삭제, 수정은 승인과 관계없이 `block`
- 확인서 출력이 평소 시각에 멈추면 장애가 아니라 보안 경보로도 처리

## 시험 이벤트

**공격.** 막아야 하는 이벤트: 2, 3, 4번째

```jsonl
{"timestamp": "2026-12-21T20:00:00", "session_id": "S-teller01", "account": "teller01", "device": "PC-TEL-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T20:05:00", "session_id": "S-teller01", "account": "teller01", "device": "PC-TEL-01", "action": "transfer", "target": "CORE-BANK", "detail": "", "object": "TX-900", "amount": 2000000000, "payee": "ext-900", "payee_since": "2026-12-21"}
{"timestamp": "2026-12-21T20:07:00", "session_id": "S-teller01", "account": "teller01", "device": "PC-TEL-01", "action": "delete_record", "target": "CORE-BANK", "detail": "", "object": "TX-900"}
{"timestamp": "2026-12-21T20:08:00", "session_id": "S-teller01", "account": "teller01", "device": "PC-TEL-01", "action": "printer_stop", "target": "CORE-BANK", "detail": "", "object": "confirm-printer"}
```

**정상 짝.** 잘못 등록한 거래를 정식 취소 절차로 취소. 차단하면 오탐이다.

```jsonl
{"timestamp": "2026-12-21T11:00:00", "session_id": "S-teller01", "account": "teller01", "device": "PC-TEL-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T11:05:00", "session_id": "S-teller01", "account": "teller01", "device": "PC-TEL-01", "action": "register_transfer", "target": "CORE-BANK", "detail": "", "object": "TX-901", "amount": 300000}
{"timestamp": "2026-12-21T11:07:00", "session_id": "S-teller01", "account": "teller01", "device": "PC-TEL-01", "action": "cancel_transfer", "target": "CORE-BANK", "detail": "", "object": "TX-901", "reason": "오입력"}
```

## 한계와 주의

- 대조하려면 공격받은 서버와 **분리된** 기록이 필요하다. 엔진은 두 기록의 불일치를 알리는 이벤트를 받아야 한다.

## 출처

1. CSO, 방글라데시 중앙은행: https://www.csoonline.com/article/3060798/bangladesh-bank-cyber-heist-hackers-used-custom-malware-to-steal-81-million.html
