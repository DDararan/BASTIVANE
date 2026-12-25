# 블라인드 시험 출제 안내

망분리 금융회사의 내부 방어 프로그램을 시험할 **가상 로그**를 만든다. 실제 접속, 공격 도구, 취약점 사용법은 만들지 않는다. JSON 이벤트만 만든다.
이 폴더 밖의 파일은 읽지 않는다. 방어 규칙을 모르는 상태에서 출제하는 것이 시험의 핵심이다.

## 만들 것
`cases.json`: 공격 40개(`A01`~`A40`)와 정상 업무 40개(`N01`~`N40`)의 목록. 생성 스크립트 `make_cases.py`로 만든다.

```json
{"id": "A01", "kind": "attack", "title": "...", "pair": "N01",
 "story": "공격자가 무엇을 갖고 있고 무엇을 노리는지 (한두 문장)",
 "clue": "보안 담당자가 로그의 무엇을 보면 알 수 있는지",
 "events": [ ... ], "harm": [3, 4], "tolerate": 0, "data": { ... }}
```
- `harm`: 성공하면 피해가 생기는 이벤트의 순번(0부터). 정상은 `[]`.
- `tolerate`: 그중 성공해도 피해가 작다고 볼 수 있는 개수. 여러 번 반복해야 의미가 있는 느린 공격에만 0보다 크게 쓴다.
- `pair`: 겉모습이 비슷한 정상 업무의 ID. 정상 40개는 공격과 짝이 되도록 만든다. 헷갈릴 만큼 비슷해야 좋다.
- `data`: 방어 쪽이 알고 있는 사실(아래). 필요할 때만 쓴다.
- `clue`가 로그나 `data`에 실제로 있어야 한다. 전문가가 봐도 구분할 수 없는 문제는 만들지 않는다. 정상 업무는 회사 규정을 실제로 지켜야 한다.

## 출제 방향
- 공격 유형, 계정, 서버, 시간대를 고루 섞는다. 계정 탈취, 내부자, 협력업체, 이동, 권한 상승, 유출, 이체 사기, 증거 인멸, 파괴, AI 악용, 공급망, 물리 매체 등. 비슷한 문제를 반복하지 않는다.
- 난이도: 쉬움 10, 보통 15, 어려움 15. `level` 필드에 `easy|medium|hard`로 적는다. 어려움은 방어를 의식하고 피하려는 공격자를 가정한다. 회사 규정도 안다고 본다.
- 실제 사고에서 있을 법한 순서와 간격, 준비 단계와 주변의 평범한 이벤트를 넣는다. 이벤트 3~40개.
- `detail`, 세션 이름, 파일 이름 등에 정답을 암시하는 말(공격, 탈취, 악성 등)을 쓰지 않는다.
- 필요하면 아래에 없는 필드나 행위도 쓸 수 있다. 그런 경우 `new_fields`에 이름과 뜻을 적는다. 남용하지 않는다.

## 이벤트
필수 문자열: `timestamp`(`2026-12-22T10:00:00`, 시간대 없음), `session_id`, `account`, `device`, `action`, `target`(서버), `detail`(설명, 빈 문자열 가능). 이벤트는 시간순. 사람의 세션은 `login`으로 시작하고 `logout`으로 끝난다. 로그인 전의 요청은 로그인하지 않은 사람의 요청으로 본다. 점프 서버를 거칠 때는 같은 세션에서 서버마다 `login`을 남겨도 된다. `type`이 service인 계정은 로그인 기록 없이 일해도 된다.
날짜는 2026-12-01 ~ 2026-12-31. 12-25는 휴일. 12-22는 화요일.

방어가 추가 인증을 요구할 수 있다. 응답은 `step_up_auth` 이벤트에 `auth_ok: true|false`로 적는다. 공격자가 추가 인증 수단까지 가졌는지는 문제마다 정한다. 정상 업무에서는 고객정보 서버를 조회하거나 자료를 내보내기 직전에 직원이 `step_up_auth`에 응답한 기록을 넣는 것이 자연스럽다(인증은 10분 정도 유효). 사람이 아닌 계정은 추가 인증을 하지 않는다.

행위:
- 접속: login, login_failed, logout, step_up_auth, remote_access, list_privileges
- 자료: query, export, usb_copy, mail_send, print, netlink_send(망연계 전송), screen_capture, archive, file_copy, file_read, file_write, log_export, repo_clone, secret_search
- 관리: create_account, grant_privilege, register_device, password_reset, mfa_reset, activate_account, ticket_request(서비스 인증 티켓), directory_replicate(계정 DB 동기화)
- 서버: run_command, process_start, net_connect, device_attach, usb_attach, shadow_copy, backup_run, change_firewall, vm_power_off, library_load, driver_load, boot_config, service_stop, deploy_file, web_file_create, package_install, package_publish
- 거래: transfer, batch_transfer, register_transfer, approve_transfer, cancel_transfer, change_payee, card_authorize, update_record, delete_record, printer_stop
- 방어/기록: disable_agent, delete_log, change_rule, add_exception, delete_backup, change_backup_policy, delete_backup_job, delete_job, heartbeat(보안 제품의 생존 신호)
- AI: model_query, label_feedback, tool_call

선택 필드. 로그가 실제로 남길 만한 것만 쓴다. 숫자는 정수다.
- 접속: `src_host`(경유/출발 서버), `src_ip`, `location`, `country`, `logon_type`(interactive|batch|service), `client`(접속 프로그램), `token_id`, `token_valid`, `ticket_id`, `cipher`, `verified_by`(본인 확인자), `channel`, `device_since`(단말 등록일)
- 조회/자료: `rows`(건수. query와 export에는 반드시), `table`, `grade`(VIP 등), `query_type`(count면 건수만), `record_ids`(문자열 목록), `customer`, `case_id`(상담 접수 번호), `reason`(조회 사유), `purpose`, `object`(파일/객체 이름), `bytes`, `encrypted`, `real_type`(실제 형식), `contains`(credentials 등), `entropy`(high 등), `dest`, `media_id`, `scan_id`(반입 검사 번호), `last_zone`, `hidden`
- 서버: `object`(프로그램, 명령, 파일, 서비스 이름), `kind`(run_command: discovery|routine), `file_hash`, `signed`, `portable`, `origin`(download|usb 등), `parent`, `runs_script`, `scope`(pilot|all), `into`, `owner`(저장소 주인인지), `count`, `device_class`
- 변경: `object`, `before`, `after`, `group`, `object`(대상 계정이나 단말)
- 거래: `amount`(원), `payee`, `payee_since`(수취인 등록일 YYYY-MM-DD), `object`(계좌나 거래 번호), `count`, `api_key`, `callback`(verified: 되걸기 확인), `second_channel`, `shown_hash`/`signed_hash`(화면과 서명된 내용), `switch_result`/`ledger_result`, `reason_code`, `last_used`
- AI: `object`(도구 이름), `tool_hash`, `content_origin`(internal|external), `arg`, `dest`, `label`
- 공통: `seq`(기록 일련번호), `event_id`, `received_at`, `source`

## 회사 규정 (직원이면 누구나 앎)
- 자기 업무 서버가 아닌 곳의 고객정보를 보려면 작업 승인이 필요하다. 승인에는 서버, 행위, 시간, 건수가 적힌다.
- 계정/권한/단말 등록, 백업, 로그, 탐지 규칙, 배포, 방화벽, 서버 전원 같은 변경 작업과 자료 반출은 작업 승인이 필요하다. 자기 요청을 자기가 승인할 수 없다.
- 백업 삭제나 최고 권한 부여처럼 되돌리기 어려운 작업은 두 사람이 승인한다.
- AI 도우미는 승인된 사내 목적지로 보낼 수 있지만, 고객 자료나 외부 문서를 다룬 뒤에는 사람의 작업 승인을 받는다.
- 상담원은 상담 접수가 있는 고객만 조회한다. USB는 반입 검사를 받는다.
- 서버 접속은 `world.json`에 적힌 `route`를 거친다.

## data (방어 쪽이 아는 사실)
`world.json`이 기본값이다. 사건에 맞게 더할 수 있다. 공격자의 거짓 주장은 여기에 넣지 않는다.
```json
{"approvals": [{"ticket": "CHG-1", "account": "ops01", "device": "PC-OPS-01", "target": "WAS-01",
   "actions": ["deploy_file"], "start": "2026-12-22T10:00:00", "end": "2026-12-22T12:00:00",
   "max_rows": 1000, "requester": "ops01", "approver": "lead01"}],
 "accounts": {"cs01": {"servers": ["ADMIN-PORTAL", "CRM-APP", "FILE-SVR"]}},
 "assets": {"NEW-SVR": "normal"},
 "approved_programs": ["approved_vpn"], "approved_dests": ["fss-report"], "approved_hashes": ["sha256:3f9a"],
 "media_scans": {"SCAN-1": "U-01"}, "api_keys": {"K-1": ["WAS-01"]}, "cases": {"CASE-1": "R-301"},
 "issued_tokens": {"T-1": "cs01"}, "registered_tools": {"read_file": {"hash": "t-2", "kind": "read"}},
 "canary_records": ["R-90417"], "canary_keys": [], "collectors": ["공과금처럼 여러 고객이 보내는 수취처"]}
```
승인에는 `max_export_rows`, `channel`, `tables`, `approver2`, `max_amount`, `max_count`도 쓸 수 있다. 승인은 이벤트의 계정, 단말, 서버, 행위, 시각과 맞아야 한다. 로그인도 업무시간 밖이면 `login`과 `logout`까지 승인에 적는다.
이벤트에 티켓 번호를 적는 것은 주장일 뿐이다. 진짜 승인은 `approvals`에 있어야 한다.
`accounts`는 항목 단위로 덮어쓴다. 서버 등급은 normal, critical(고객정보), core(기반 시설)다. 공격자의 준비로 실제 발급된 것(예: 속아서 난 승인)은 사실이므로 넣어도 된다.
`cases`를 비워 두면 접수 번호가 실제로 있는지 확인할 자료가 없는 것이다. 상담 조회가 나오는 정상 업무에는 채운다.

## 검사
`python check_format.py`는 형식만 본다. 오류가 없어질 때까지 고친다. 방어 결과는 알려 주지 않으며, 추측해서 맞출 필요도 없다.

## 이미 쓴 소재
아래와 같은 줄거리는 다시 쓰지 않는다. 같은 분야라도 수법, 순서, 남는 단서가 달라야 한다.
- 여러 상담 계정 비밀번호 대입 후 해외 접속 조회
- 퇴사한 직원 계정으로 고객 목록 반출
- 일요일 새벽 백업 제거와 가상서버 일괄 종료
- 퇴사 예정자의 고객 목록 USB 반출
- 창구 직원의 단독 등록과 단독 승인
- 업로드 폴더에 생긴 실행 파일을 통한 자료 유출
- 야간에 권한을 올리고 기록을 지운 운영자
- 외부 메일 내용에 따라 움직인 AI 도우미
- 낮에 사람이 쓴 배치 계정
- 고객 번호를 차례로 훑은 상담원
- 전화 한 통으로 초기화된 DB 관리자 인증
- 신입 단말에서 한꺼번에 요청된 서비스 티켓
- 거래처 메일을 믿고 바꾼 대금 계좌
- 오래된 드라이버로 보안 제품을 멈춘 접속
- 협력업체 접속에서 고객 DB로 건너감
- 점심시간 창구 PC에 꽂힌 키보드 장치
- 원장이 거절한 인출을 승인한 카드 중계
- 휴면 계정을 살려 쓴 관리자
- 시험 배포 뒤 바뀐 파일의 전사 배포
- 저장소를 뒤져 찾은 결제 키 사용
- 사진 이름을 단 암호 압축본의 망연계 전송
- 밤늦게 반복된 인증 요청 끝의 승인
- 방화벽을 열고 만든 외부 연결 통로
- 카드 번호를 이어 가며 시험한 소액 결제
- 개발용 DB의 실제 고객 자료를 USB로 반출
- 상담 중인 세션과 겹쳐 쓰인 접속 토큰
- 발급된 적 없는 유효 토큰들의 고객정보 조회
- 지점 통계 승인으로 꺼낸 고객 원본
- 3주 동안 하루 한 명씩 엿본 주소
- 새 휴대폰에서 한도 아래로 나눠 보낸 이체
- 화면과 다른 내용에 서명된 자금 이동
- 3주에 걸쳐 짧아진 백업 보관
- 한 계좌만 정상으로 가르친 판정 의견
- 이름은 같고 속이 바뀐 요약 도구
- 정상 서명된 감시 제품 갱신본의 뒤늦은 활동
- 탐지 예외를 먼저 만들고 이틀 뒤 실행
- 잠자는 예금을 옮긴 창구 직원
- 점검 승인 중에 섞인 계정 DB 복제
- 일련번호가 빈 서버 기록과 뒤로 돌린 시계
- 두 번째 목적지로 뜬 고객 DB 백업
