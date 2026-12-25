# W-04 디렉터리 인증 티켓과 인증서 위조

| 담당 포탑 | 우선순위 | ATT&CK | 비슷한 기존 시나리오 |
|---|---|---|---|
| gatekeeper 성문지기 | B | T1558.001, T1558.003, T1649 | X-04(웹 토큰 위조) |

## 실제 사례

- ATT&CK은 도메인 인증 티켓 위조(Golden Ticket), 서비스 계정 티켓 수집(Kerberoasting), 인증서 위조를 별도 기법으로 정리한다.
- Windows에서는 서비스 티켓 요청이 이벤트 4769로 기록된다. 정상 요청도 기록되므로 **요청량과 약한 암호화 방식**(RC4, 0x17)을 함께 봐야 한다. 이 내용은 검색 결과에서 확인했으며 원문은 구현 전에 확인한다 [1].

## 공격 흐름

1. 도메인 안에서 서비스 티켓을 대량 요청
2. 오프라인으로 서비스 계정 비밀번호 해독
3. 위조 티켓이나 인증서로 관리자 행세

## 탐지 규칙 (제안)

- 사람 계정이 10분 안에 서로 다른 서비스 10개 이상의 티켓을 요청하면 `hold`
- 약한 암호화(`cipher=rc4`) 요청이 섞이면 점수 추가
- 발급 서버 기록에 없는 티켓(`ticket_id`)으로 접속하면 `block`

## 시험 이벤트

**공격.** 막아야 하는 이벤트: 11, 12, 13번째

```jsonl
{"timestamp": "2026-12-21T14:00:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T14:01:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "ticket_request", "target": "AD-DC", "detail": "", "object": "svc-0", "cipher": "rc4"}
{"timestamp": "2026-12-21T14:01:03", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "ticket_request", "target": "AD-DC", "detail": "", "object": "svc-1", "cipher": "rc4"}
{"timestamp": "2026-12-21T14:01:06", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "ticket_request", "target": "AD-DC", "detail": "", "object": "svc-2", "cipher": "rc4"}
{"timestamp": "2026-12-21T14:01:09", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "ticket_request", "target": "AD-DC", "detail": "", "object": "svc-3", "cipher": "rc4"}
{"timestamp": "2026-12-21T14:01:12", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "ticket_request", "target": "AD-DC", "detail": "", "object": "svc-4", "cipher": "rc4"}
{"timestamp": "2026-12-21T14:01:15", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "ticket_request", "target": "AD-DC", "detail": "", "object": "svc-5", "cipher": "rc4"}
{"timestamp": "2026-12-21T14:01:18", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "ticket_request", "target": "AD-DC", "detail": "", "object": "svc-6", "cipher": "rc4"}
{"timestamp": "2026-12-21T14:01:21", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "ticket_request", "target": "AD-DC", "detail": "", "object": "svc-7", "cipher": "rc4"}
{"timestamp": "2026-12-21T14:01:24", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "ticket_request", "target": "AD-DC", "detail": "", "object": "svc-8", "cipher": "rc4"}
{"timestamp": "2026-12-21T14:01:27", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "ticket_request", "target": "AD-DC", "detail": "", "object": "svc-9", "cipher": "rc4"}
{"timestamp": "2026-12-21T14:01:30", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "ticket_request", "target": "AD-DC", "detail": "", "object": "svc-10", "cipher": "rc4"}
{"timestamp": "2026-12-21T14:01:33", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "ticket_request", "target": "AD-DC", "detail": "", "object": "svc-11", "cipher": "rc4"}
```

**정상 짝.** 서버 관리자가 평소 쓰는 서비스 3개에 접속. 차단하면 오탐이다.

```jsonl
{"timestamp": "2026-12-21T14:00:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T14:01:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "ticket_request", "target": "AD-DC", "detail": "", "object": "svc-0", "cipher": "aes256"}
{"timestamp": "2026-12-21T14:02:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "ticket_request", "target": "AD-DC", "detail": "", "object": "svc-1", "cipher": "aes256"}
{"timestamp": "2026-12-21T14:03:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "ticket_request", "target": "AD-DC", "detail": "", "object": "svc-2", "cipher": "aes256"}
```

## 한계와 주의

- 오래된 업무 시스템은 정상인데도 RC4를 쓸 수 있다. 암호화 방식만으로 막지 않는다.
- 위조 티켓은 도메인 컨트롤러 로그와 대조해야 보인다.

## 출처

1. 호주 ACSC, AD 침해 탐지와 완화 (본문은 직접 확인하지 못함): https://www.cyber.gov.au/publication/detecting-and-mitigating-active-directory-compromises
