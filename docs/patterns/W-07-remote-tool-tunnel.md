# W-07 정상 원격제어 도구와 터널 설치

| 담당 포탑 | 우선순위 | ATT&CK | 비슷한 기존 시나리오 |
|---|---|---|---|
| watchtower 망루 | A | T1219, T1572 | 없음 |

## 실제 사례

- Scattered Spider는 TeamViewer, AnyDesk, ScreenConnect 같은 정상 도구와 Ngrok, Tailscale 같은 터널을 쓴다. CISA는 이 도구들의 사용 자체가 악성을 뜻하지는 않는다고 했다 [1].

## 공격 흐름

1. 내부 단말에 원격제어 도구 설치
2. 망연계나 프록시를 거쳐 외부와 터널 연결
3. 정상 업무처럼 원격 조종

## 탐지 규칙 (제안)

- 승인 목록에 없는 원격제어 도구나 터널의 실행은 `hold`
- 실행 후 같은 단말에서 60초 이하의 일정한 간격으로 외부 연결이 10회 이상 반복되면 `block`
- 설치 없이 임시 폴더에서 실행(`portable=true`)하면 점수 추가

## 시험 이벤트

**공격.** 막아야 하는 이벤트: 2, 12, 13번째

```jsonl
{"timestamp": "2026-12-21T11:00:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T11:03:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "process_start", "target": "NETLINK-GW", "detail": "", "object": "tunnel_client", "portable": true}
{"timestamp": "2026-12-21T11:04:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "net_connect", "target": "NETLINK-GW", "detail": "", "dest": "ext-77", "bytes": 600}
{"timestamp": "2026-12-21T11:05:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "net_connect", "target": "NETLINK-GW", "detail": "", "dest": "ext-77", "bytes": 600}
{"timestamp": "2026-12-21T11:06:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "net_connect", "target": "NETLINK-GW", "detail": "", "dest": "ext-77", "bytes": 600}
{"timestamp": "2026-12-21T11:07:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "net_connect", "target": "NETLINK-GW", "detail": "", "dest": "ext-77", "bytes": 600}
{"timestamp": "2026-12-21T11:08:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "net_connect", "target": "NETLINK-GW", "detail": "", "dest": "ext-77", "bytes": 600}
{"timestamp": "2026-12-21T11:09:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "net_connect", "target": "NETLINK-GW", "detail": "", "dest": "ext-77", "bytes": 600}
{"timestamp": "2026-12-21T11:10:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "net_connect", "target": "NETLINK-GW", "detail": "", "dest": "ext-77", "bytes": 600}
{"timestamp": "2026-12-21T11:11:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "net_connect", "target": "NETLINK-GW", "detail": "", "dest": "ext-77", "bytes": 600}
{"timestamp": "2026-12-21T11:12:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "net_connect", "target": "NETLINK-GW", "detail": "", "dest": "ext-77", "bytes": 600}
{"timestamp": "2026-12-21T11:13:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "net_connect", "target": "NETLINK-GW", "detail": "", "dest": "ext-77", "bytes": 600}
{"timestamp": "2026-12-21T11:14:00", "session_id": "S-cs02", "account": "cs02", "device": "PC-CS-02", "action": "net_connect", "target": "NETLINK-GW", "detail": "", "dest": "ext-77", "bytes": 600}
```

**정상 짝.** 승인된 원격지원 도구로 장애 처리. 차단하면 오탐이다.

```jsonl
{"timestamp": "2026-12-21T11:00:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T11:03:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "process_start", "target": "WAS-01", "detail": "", "object": "approved_remote_support", "ticket": "INC-7001"}
{"timestamp": "2026-12-21T11:05:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "remote_access", "target": "WAS-01", "detail": ""}
```

## 한계와 주의

- 망분리가 지켜지면 외부 터널은 실패한다. **연결 시도 자체**가 강한 신호이므로 실패한 연결도 기록해야 한다.

## 출처

1. CISA AA23-320A (2025-07-29 개정): https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a
