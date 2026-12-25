# W-09 USB로 폐쇄망을 오가는 악성코드

| 담당 포탑 | 우선순위 | ATT&CK | 비슷한 기존 시나리오 |
|---|---|---|---|
| watchtower 망루 | A | T1091, T1092, T1052.001 | C-14(USB로 자료 반출). 여기서는 **반입과 실행**이 핵심이다 |

## 실제 사례

- GoldenJackal은 유럽 정부 기관의 분리망을 USB로 침투했다. 인터넷 PC에 꽂은 USB에 실행 파일을 넣고, 그 USB를 분리망 PC에 꽂으면 실행됐다. USB에는 숨김 폴더를 만들었다 [1].
- 활동 기간은 2022년 5월부터 2024년 3월까지였다 [1].

## 공격 흐름

1. 인터넷 PC에서 USB 감염
2. 분리망 PC에 같은 USB 연결, 실행
3. 분리망 정보를 USB에 저장
4. USB가 인터넷 PC로 돌아가면 전송

## 탐지 규칙 (제안)

- 같은 USB(`media_id`)가 **양쪽 망에서 모두** 쓰이면 `hold`. 반입 검사 기록(`scan_id`)이 있으면 허용
- USB 연결 후 5분 안에 USB의 실행 파일이 실행되면 `block`
- USB에 숨김 폴더가 생기거나 실행 파일이 새로 생기면 점수 추가

## 시험 이벤트

**공격.** 막아야 하는 이벤트: 2, 3, 4번째

```jsonl
{"timestamp": "2026-12-21T10:00:00", "session_id": "S-cs01", "account": "cs01", "device": "PC-CS-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T10:05:00", "session_id": "S-cs01", "account": "cs01", "device": "PC-CS-01", "action": "usb_attach", "target": "FILE-SVR", "detail": "", "media_id": "U-31", "last_zone": "internet"}
{"timestamp": "2026-12-21T10:06:00", "session_id": "S-cs01", "account": "cs01", "device": "PC-CS-01", "action": "process_start", "target": "FILE-SVR", "detail": "", "object": "U-31/report.exe", "origin": "usb"}
{"timestamp": "2026-12-21T10:15:00", "session_id": "S-cs01", "account": "cs01", "device": "PC-CS-01", "action": "usb_copy", "target": "FILE-SVR", "detail": "", "object": ".cache", "hidden": true, "media_id": "U-31", "rows": 0}
```

**정상 짝.** 검사를 거친 USB로 승인된 자료 반입. 차단하면 오탐이다.

```jsonl
{"timestamp": "2026-12-21T10:00:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T10:05:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "usb_attach", "target": "FILE-SVR", "detail": "", "media_id": "U-07", "last_zone": "internet", "scan_id": "SCAN-88", "ticket": "CHG-7003"}
{"timestamp": "2026-12-21T10:06:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "file_read", "target": "FILE-SVR", "detail": "", "object": "U-07/patch-notes.pdf", "origin": "usb"}
```

## 한계와 주의

- USB 고유번호는 조작할 수 있다. 반입 검사대의 기록과 대조한다.
- **망분리 전제를 직접 깨는 공격**이므로 우선순위를 높게 둔다.

## 출처

1. ESET, GoldenJackal: https://www.eset.com/blog/en/research/mind-air-gap-goldenjackal-gooses-government-guardrails
