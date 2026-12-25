# W-21 AI 에이전트의 도구 설명 변조

| 담당 포탑 | 우선순위 | ATT&CK | 비슷한 기존 시나리오 |
|---|---|---|---|
| aegis 방패 | B | 해당 없음 (OWASP MCP03:2025) | F-24(로그 문구 주입) |

## 실제 사례

- AI 에이전트가 쓰는 도구의 **설명문**에 숨은 지시를 넣는 공격이다. 설명은 모델이 읽지만 사용자에게는 잘 보이지 않는다 [1].
- 에이전트가 외부 문서를 읽은 뒤 파일을 읽고 밖으로 보내는 순서로 이어질 수 있다 [2].

## 공격 흐름

1. 승인된 도구의 설명을 나중에 변경
2. 에이전트가 숨은 지시를 따름
3. 민감 파일을 읽어 다른 도구로 전송

## 탐지 규칙 (제안)

- 도구 이름, 설명, 권한의 해시를 등록하고 바뀌면 재승인 전까지 `hold`
- 외부 문서를 읽은 뒤 5분 안에 `파일 읽기 → 외부 전송` 순서가 나오면 `block`
- 에이전트 계정은 사람 계정과 분리하고, 전송과 삭제는 사람 승인이 필요

## 시험 이벤트

**공격.** 막아야 하는 이벤트: 3, 4번째

```jsonl
{"timestamp": "2026-12-21T10:00:00", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "login", "target": "ADMIN-PORTAL", "detail": "", "logon_type": "service"}
{"timestamp": "2026-12-21T10:01:00", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "tool_call", "target": "MODEL-SVR", "detail": "", "object": "read_ticket", "tool_hash": "t-1", "content_origin": "external"}
{"timestamp": "2026-12-21T10:02:00", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "tool_call", "target": "MODEL-SVR", "detail": "", "object": "read_file", "tool_hash": "t-2-changed", "arg": "customer.csv"}
{"timestamp": "2026-12-21T10:03:00", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "tool_call", "target": "MODEL-SVR", "detail": "", "object": "send_message", "tool_hash": "t-3", "dest": "ext-5"}
```

**정상 짝.** 등록된 도구로 내부 문서를 요약. 차단하면 오탐이다.

```jsonl
{"timestamp": "2026-12-21T10:00:00", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "login", "target": "ADMIN-PORTAL", "detail": "", "logon_type": "service"}
{"timestamp": "2026-12-21T10:01:00", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "tool_call", "target": "MODEL-SVR", "detail": "", "object": "read_file", "tool_hash": "t-2", "arg": "notice.txt", "content_origin": "internal"}
{"timestamp": "2026-12-21T10:02:00", "session_id": "S-svc_was", "account": "svc_was", "device": "WAS-01", "action": "tool_call", "target": "MODEL-SVR", "detail": "", "object": "summarize", "tool_hash": "t-4"}
```

## 한계와 주의

- 방어 sLLM에 도구를 주지 않으면 이 위험은 없다. 업무용 AI 에이전트를 도입할 때 필요한 패턴이다.

## 출처

1. OWASP, MCP Tool Poisoning: https://owasp.org/www-community/attacks/MCP_Tool_Poisoning
2. Elastic Security Labs, MCP: https://www.elastic.co/security-labs/mcp-tools-attack-defense-recommendations
