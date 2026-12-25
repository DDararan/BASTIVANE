# W-10 개발 패키지를 통한 자가 확산

| 담당 포탑 | 우선순위 | ATT&CK | 비슷한 기존 시나리오 |
|---|---|---|---|
| watchtower 망루 | B | T1195.001, T1552.004 | X-11(배포 서버 악용) |

## 실제 사례

- 2025년 9월 Shai-Hulud 웜이 npm 패키지 500개 이상을 감염시켰다 [2].
- 11월 변종은 **설치 전 단계**에서 실행돼 개발 토큰과 클라우드 키를 수집하고, 피해자가 관리하는 다른 패키지에도 악성 버전을 배포했다. 유출에 실패하면 홈 폴더 삭제를 시도했다 [1].

## 공격 흐름

1. 감염된 패키지를 내부 저장소로 반입
2. 설치 스크립트가 키와 토큰 파일을 읽음
3. 개발자 권한으로 다른 패키지에 배포
4. 확산

## 탐지 규칙 (제안)

- 반입 승인 해시가 없는 패키지 설치는 `hold`
- `install_script` 실행 후 10분 안에 키 파일을 읽으면 `block`
- 한 계정이 1시간 안에 패키지 3개 이상을 배포하면 `hold`

## 시험 이벤트

**공격.** 막아야 하는 이벤트: 2, 3, 6, 7번째

```jsonl
{"timestamp": "2026-12-21T10:00:00", "session_id": "S-deploy01", "account": "deploy01", "device": "PC-DEP-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T10:05:00", "session_id": "S-deploy01", "account": "deploy01", "device": "PC-DEP-01", "action": "package_install", "target": "DEPLOY-SVR", "detail": "", "object": "lib-a", "file_hash": "sha256:77aa", "runs_script": true}
{"timestamp": "2026-12-21T10:06:00", "session_id": "S-deploy01", "account": "deploy01", "device": "PC-DEP-01", "action": "file_read", "target": "DEPLOY-SVR", "detail": "", "object": ".npmrc", "contains": "credentials", "parent": "install_script"}
{"timestamp": "2026-12-21T10:08:00", "session_id": "S-deploy01", "account": "deploy01", "device": "PC-DEP-01", "action": "package_publish", "target": "DEPLOY-SVR", "detail": "", "object": "inner-0"}
{"timestamp": "2026-12-21T10:09:00", "session_id": "S-deploy01", "account": "deploy01", "device": "PC-DEP-01", "action": "package_publish", "target": "DEPLOY-SVR", "detail": "", "object": "inner-1"}
{"timestamp": "2026-12-21T10:10:00", "session_id": "S-deploy01", "account": "deploy01", "device": "PC-DEP-01", "action": "package_publish", "target": "DEPLOY-SVR", "detail": "", "object": "inner-2"}
{"timestamp": "2026-12-21T10:11:00", "session_id": "S-deploy01", "account": "deploy01", "device": "PC-DEP-01", "action": "package_publish", "target": "DEPLOY-SVR", "detail": "", "object": "inner-3"}
```

**정상 짝.** 승인된 패키지 설치와 정기 배포 1건. 차단하면 오탐이다.

```jsonl
{"timestamp": "2026-12-21T10:00:00", "session_id": "S-deploy01", "account": "deploy01", "device": "PC-DEP-01", "action": "login", "target": "ADMIN-PORTAL", "detail": ""}
{"timestamp": "2026-12-21T10:05:00", "session_id": "S-deploy01", "account": "deploy01", "device": "PC-DEP-01", "action": "package_install", "target": "DEPLOY-SVR", "detail": "", "object": "lib-b", "file_hash": "sha256:3f9a", "runs_script": false}
{"timestamp": "2026-12-21T11:00:00", "session_id": "S-deploy01", "account": "deploy01", "device": "PC-DEP-01", "action": "package_publish", "target": "DEPLOY-SVR", "detail": "", "object": "inner-1", "ticket": "CHG-7004"}
```

## 한계와 주의

- 내부 저장소에 이미 감염된 버전이 들어와 있으면 해시 승인만으로는 막지 못한다. 반입 전에 대기 기간을 두는 방법이 있다.

## 출처

1. Unit 42, Shai-Hulud: https://unit42.paloaltonetworks.com/npm-supply-chain-attack/
2. CISA npm 경보: https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem
