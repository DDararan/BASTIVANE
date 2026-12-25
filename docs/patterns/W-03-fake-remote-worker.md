# W-03 위장 취업자와 대리 접속

| 담당 포탑 | 우선순위 | ATT&CK | 비슷한 기존 시나리오 |
|---|---|---|---|
| gatekeeper 성문지기 | B | T1078, T1219 | 없음 |

## 실제 사례

- FBI는 북한 IT 인력이 원격 데스크톱 프로그램과 IP-KVM 장비(TinyPilot, PiKVM 등)를 쓴다고 경고했다. **한 가지 지표만으로는 확실히 식별할 수 없다**고 했다 [1].
- 발각된 뒤 빼낸 소스코드로 협박했고, 짧은 시간에 한 계정으로 여러 번 로그인하는 징후가 있다 [2].
- Mandiant가 조사한 IT 인력 사건의 탐지까지 걸린 기간은 중앙값 122일이다 [3].

## 공격 흐름

1. 다른 사람 신분으로 채용
2. 회사 노트북을 제3의 장소에 두고 원격 조종
3. 여러 사람이 한 계정을 교대로 사용
4. 자료를 쌓아 두었다가 반출하거나 협박

## 탐지 규칙 (제안)

- 원격제어 프로그램, IP-KVM 장치 연결, 신고와 다른 위치 중 **2개 이상**이 겹칠 때만 `auth`와 담당자 알림
- 신규 입사자나 외부 인력의 저장소 전체 복제는 `hold`
- 징후 하나로는 차단하지 않고 점수도 낮게(10~20) 준다

## 시험 이벤트

**공격.** 막아야 하는 이벤트: 4번째

```jsonl
{"timestamp": "2026-12-21T10:00:00", "session_id": "S-vendor01", "account": "vendor01", "device": "PC-VEN-01", "action": "login", "target": "ADMIN-PORTAL", "detail": "", "location": "지점C"}
{"timestamp": "2026-12-21T10:01:00", "session_id": "S-vendor01", "account": "vendor01", "device": "PC-VEN-01", "action": "device_attach", "target": "ADMIN-PORTAL", "detail": "", "object": "IP-KVM", "device_class": "hid"}
{"timestamp": "2026-12-21T10:03:00", "session_id": "S-vendor01", "account": "vendor01", "device": "PC-VEN-01", "action": "process_start", "target": "ADMIN-PORTAL", "detail": "", "object": "remote_desktop"}
{"timestamp": "2026-12-21T10:20:00", "session_id": "S-vendor01", "account": "vendor01", "device": "PC-VEN-01", "action": "repo_clone", "target": "FILE-SVR", "detail": "", "object": "all-repos", "count": 140}
```

**정상 짝.** 재택 직원이 승인된 원격 접속 프로그램을 사용. 차단하면 오탐이다.

```jsonl
{"timestamp": "2026-12-21T10:00:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "login", "target": "ADMIN-PORTAL", "detail": "", "location": "자택"}
{"timestamp": "2026-12-21T10:03:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "process_start", "target": "ADMIN-PORTAL", "detail": "", "object": "approved_vpn"}
{"timestamp": "2026-12-21T10:20:00", "session_id": "S-ops01", "account": "ops01", "device": "PC-OPS-01", "action": "remote_access", "target": "WAS-01", "detail": ""}
```

## 한계와 주의

- 국적, 이름, 말투 같은 **개인 특성을 지표로 쓰면 안 된다**. 기술적 징후와 본인 확인 절차로만 판단한다.
- 망분리 내부망에서는 재택 접속 자체가 드물어 외주 인력 위주로 적용한다.

## 출처

1. FBI IC3 PSA261013 (2026-10-13): https://www.ic3.gov/PSA/2026/PSA261013
2. FBI IC3 PSA250123 (2025-01-23): https://www.ic3.gov/PSA/2025/PSA250123
3. Mandiant M-Trends 2026: https://www.gstatic.com/security-marketing/m-trends-2026-en.pdf
