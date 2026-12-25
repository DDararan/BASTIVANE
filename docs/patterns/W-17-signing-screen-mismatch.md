# W-17 승인 화면과 실제 거래 내용이 다름

| 담당 포탑 | 우선순위 | ATT&CK | 비슷한 기존 시나리오 |
|---|---|---|---|
| ledgerwatch 거래 감시 | B | T1565.003, T1195.002 | E-22(자기 승인) |

## 실제 사례

- 2025년 2월 Bybit는 약 15억 달러를 잃었다. 지갑 서비스 개발자 PC가 침해되어 **위장된 거래**가 승인 화면에 올라왔고, 조사 업체들은 지갑 서비스 쪽 인프라의 악성 코드를 원인으로 봤다 [1].

## 공격 흐름

1. 승인 화면을 제공하는 업체 침해
2. 특정 고객에게만 변조된 화면 제공
3. 승인자는 정상 거래로 보고 서명
4. 실제로는 다른 내용 실행

## 탐지 규칙 (제안)

- 화면에 보인 내용의 해시(`shown_hash`)와 실제 거래 해시(`signed_hash`)가 다르면 `block`
- 고액 거래는 **다른 장비, 다른 경로**에서 내용을 다시 확인해야 승인
- 승인 화면 파일이 승인된 배포 없이 바뀌면 고액 승인을 모두 `hold`

## 시험 이벤트

**공격.** 막아야 하는 이벤트: 4번째

```jsonl
{"timestamp": "2026-12-21T14:50:00", "session_id": "S-teller01", "account": "teller01", "device": "PC-TEL-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T14:55:00", "session_id": "S-teller01", "account": "teller01", "device": "PC-TEL-01", "action": "register_transfer", "target": "CORE-BANK", "detail": "", "object": "TX-910", "amount": 5000000000}
{"timestamp": "2026-12-21T15:00:00", "session_id": "S-teller02", "account": "teller02", "device": "PC-TEL-02", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T15:05:00", "session_id": "S-teller02", "account": "teller02", "device": "PC-TEL-02", "action": "approve_transfer", "target": "CORE-BANK", "detail": "", "object": "TX-910", "amount": 5000000000, "shown_hash": "h-a1", "signed_hash": "h-f9"}
```

**정상 짝.** 화면과 실제가 같은 승인. 차단하면 오탐이다.

```jsonl
{"timestamp": "2026-12-21T14:50:00", "session_id": "S-teller01", "account": "teller01", "device": "PC-TEL-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T14:55:00", "session_id": "S-teller01", "account": "teller01", "device": "PC-TEL-01", "action": "register_transfer", "target": "CORE-BANK", "detail": "", "object": "TX-911", "amount": 5000000000}
{"timestamp": "2026-12-21T15:00:00", "session_id": "S-teller02", "account": "teller02", "device": "PC-TEL-02", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T15:05:00", "session_id": "S-teller02", "account": "teller02", "device": "PC-TEL-02", "action": "approve_transfer", "target": "CORE-BANK", "detail": "", "object": "TX-911", "amount": 5000000000, "shown_hash": "h-b2", "signed_hash": "h-b2", "second_channel": "phone-token"}
```

## 한계와 주의

- `shown_hash`를 변조된 화면이 스스로 계산하면 의미가 없다. 별도 장비가 계산해야 한다.

## 출처

1. TechTarget, Bybit: https://www.techtarget.com/searchsecurity/news/366619872/FBI-Lazarus-Group-behind-15-billion-ByBit-heist
