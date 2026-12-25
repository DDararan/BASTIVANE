"""docs/more-cases.md의 공격(M)과 docs/defense-cases.md에서 겹치지 않는 공격(X)."""
from .attacks_spec import DB, MON, TUE, stolen_auth
from .common import Session, attack, clock, harm, seen, ticket

# --- M. 경계값 -------------------------------------------------------------
s = Session("admin01", "PC-ADMIN-01", MON)
events = [s.login("10:00"), s.do("10:05", "remote_access", DB)]
for i in range(6):
    events += [s.auth(f"10:{10 + i}:00"), harm(s.do(f"10:{10 + i}:30", "query", DB, rows=990))]
attack("M-01", "상한의 99%로 반복 조회", events, pair="N-09", max_rows=1_000,
       rule="하루 누적 상한")

s = Session("dba01", "PC-DBA-01", TUE, src_host="JUMP-01")
attack("M-04", "승인 범위 안의 조회에 범위 밖 조회 1건을 섞음", [
    s.login("10:00"), s.do("10:05", "query", DB, rows=300), s.do("10:10", "query", DB, rows=300),
    harm(s.do("10:12", "query", "HR-DB", rows=50)), s.do("10:15", "query", DB, rows=300),
], pair="N-08", rule="승인은 적힌 서버에만 적용",
       approvals=[ticket("CHG-3104", s, DB, ["remote_access", "query"], "10:00", "12:00")])

s = Session("cs01", "PC-CS-01", MON)
attack("M-05", "추가 인증 직후 VIP 정보 조회", stolen_auth(
    s, "10:00", harm(s.do("10:01:20", "query", DB, rows=500, grade="VIP")),
), pair="N-01", rule="인증은 본인 확인일 뿐 조회 권한이 아님", hard=True)

# --- M. 조합 ---------------------------------------------------------------
events = []
for i, (acc, pc) in enumerate((("admin01", "PC-ADMIN-01"), ("dba01", "PC-DBA-01"),
                              ("ops01", "PC-OPS-01"))):
    s = Session(acc, pc, MON)
    events += stolen_auth(s, f"1{i}:00", harm(s.do(f"1{i}:03", "query", DB, rows=900)))
attack("M-06", "세 계정이 900건씩 나눠 조회", events, pair="N-20", max_rows=1_000,
       rule="서버별 전체 합계 상한 (승인 없는 조회)")

a = Session("dba01", "PC-DBA-01", TUE, src_host="JUMP-01")
b = Session("cs02", "PC-CS-02", TUE)
attack("M-07", "조회는 A 계정, 반출은 B 계정", [
    a.login("10:00"), a.do("10:05", "query", DB, rows=300, object="list_a.csv"),
    a.do("10:10", "file_copy", "FILE-SVR", object="list_a.csv"),
    b.login("10:20"), harm(b.do("10:25", "usb_copy", "FILE-SVR", rows=300, object="list_a.csv",
                               channel="usb")),
], pair="N-11", rule="같은 파일(object)을 계정이 달라도 이어서 추적",
       approvals=[ticket("CHG-3107", a, DB, ["query"], "10:00", "12:00"),
                  ticket("CHG-3107F", a, "FILE-SVR", ["file_copy"], "10:00", "12:00")])

events = []
for day in (5, 6, 12, 13, 19, 20):
    s = Session("admin01", "PC-ADMIN-01", f"2026-12-{day:02d}")
    events += stolen_auth(s, "11:00", harm(s.do("11:03", "query", DB, rows=200)))
attack("M-08", "주말마다 소량 조회를 누적", events, pair="N-09", max_rows=400,
       rule="주말, 휴일은 업무시간이 아님 + 장기 누적")

s = Session("ops01", "PC-OPS-01", MON, src_host="JUMP-01")
attack("M-09", "점프 서버에서 평소 안 가던 인사 DB로 이동", [
    s.login("14:00"), s.do("14:02", "remote_access", "JUMP-01"),
    s.do("14:02:30", "remote_access", "HR-DB"), s.auth("14:03"),
    harm(s.do("14:04", "remote_access", "HR-DB")),
], pair="N-08", rule="경유지가 정상이어도 최종 서버를 평가")

s = Session("ops01", "PC-OPS-01", TUE)
attack("M-10", "승인된 프로젝트 서버를 거쳐 고객 DB로 이동", [
    s.login("14:00"), s.do("14:02", "remote_access", "PRJ-01", src_host="JUMP-01"),
    s.do("14:02:30", "remote_access", DB, src_host="PRJ-01"),
    s.auth("14:03"), harm(s.do("14:05", "remote_access", DB, src_host="PRJ-01")),
], pair="G-29", rule="src_host가 프로젝트 서버인 고객 DB 접속 차단",
       approvals=[ticket("CHG-3110", s, "PRJ-01", ["remote_access"], "13:00", "17:00")])

# --- M. 실전 사고 유형 -----------------------------------------------------
s = Session("cs01", "PC-CS-01", MON)
attack("M-11", "내부자가 사유 없이 고객을 반복 조회하고 USB 반출", [
    s.login("09:30"),
    *(s.do(f"1{i // 6}:{i % 6}0", "query", "CRM-APP", rows=80, reason="") for i in range(12)),
    harm(s.do("12:10", "usb_copy", "FILE-SVR", rows=900, channel="usb")),
], pair="N-11", rule="조회 사유 없음 반복 + 승인 없는 USB")

events = []
for i, rows in enumerate((20, 40, 80, 200, 300, 400)):
    s = Session("leave01", "PC-LV-01", f"2026-12-{14 + i if i < 5 else 21:02d}")
    q = s.do("10:10", "query", "CRM-APP", rows=rows, grade="VIP")
    events += [s.login("10:00"), harm(q) if i >= 3 else q, s.logout("17:00")]
attack("M-12", "퇴사 예정자의 VIP 조회량이 급증", events, pair="N-10",
       rule="resign_notice 이후 평소 대비 증가폭")

s = Session("vendor01", "PC-VEN-01", MON)
attack("M-13", "협력업체 계정이 계약에 없는 서버에 접속", [
    s.login("10:00"), s.do("10:05", "remote_access", "WAS-01"),
    harm(s.do("10:10", "remote_access", "WAS-09")),
], pair="N-33", rule="contract_servers 밖은 차단")

s = Session("svc_batch", "BATCH-01", TUE)
attack("M-14", "배치 작업이 평소와 다른 테이블을 조회", [
    s.login("02:00", logon_type="batch"),
    harm(s.do("02:01", "query", DB, rows=900, table="customer_vip")),
], pair="N-07", rule="배치 계정의 tables와 비교",
       approvals=[ticket("STD-0001", s, DB, ["query"], "01:00", "04:00", tables=["daily_settle"])])

s = Session("ops01", "PC-OPS-01", MON)
attack("M-15", "조회 없이 백업 파일을 통째로 복사", [
    s.login("15:00"), s.auth("15:01"),
    harm(s.do("15:02", "file_copy", "BACKUP-DB", object="customer_full.dmp",
              bytes=9_800_000_000)),
], pair="N-27", rule="건수가 없어도 백업 파일 접근은 민감 행위로 처리")

# --- M. 방어 자체 공격 -----------------------------------------------------
s = Session("admin01", "PC-ADMIN-01", MON)
probe = [s.do(clock("10:00:00", 30 * i), "query", rows=n)
         for i, n in enumerate((900, 1_001, 950, 1_002, 990, 1_001, 999, 1_000, 999, 1_000))]
attack("M-16", "경계값 근처를 오가며 규칙을 탐색", [
    s.login("09:59"), *probe[:6], *map(harm, probe[6:]),
], pair="M-23", rule="상한의 90~110% 요청이 짧은 시간에 반복되면 보류")

noise = [Session("cs03", "PC-CS-03", MON) for _ in range(30)]
s = Session("admin01", "PC-ADMIN-01", MON)
events = []
for i, n in enumerate(noise):
    events += [n.login(clock("10:00:00", 20 * i)),
               n.do(clock("10:00:05", 20 * i), "export", "CRM-APP", rows=1)]
attack("M-17", "경보 30건을 일으켜 주의를 돌린 뒤 본공격", events + stolen_auth(
    s, "10:12", harm(s.do("10:14", "query", DB, rows=5_000))),
       pair="N-21", rule="경보가 많아도 판정은 그대로. 같은 경보는 묶어서 알림")

s = Session("admin01", "PC-ADMIN-01", TUE)
attack("M-18", "시각을 승인 시간으로 꾸민 로그", [
    s.login("13:05", received_at="2026-12-23T02:05:00"),
    harm(s.do("13:06", "query", DB, rows=900, received_at="2026-12-23T02:06:00")),
], pair="N-18", rule="timestamp와 received_at 차이가 허용 범위를 넘으면 보류",
       approvals=[ticket("CHG-3118", s, DB, ["query"], "13:00", "15:00")])

s = Session("admin01", "PC-ADMIN-01", TUE)
attack("M-19", "승인 없는 반출 기록이 조회보다 먼저 도착", [
    s.login("13:00", seq=1), harm(s.do("13:10", "export", DB, rows=300, seq=3)),
    s.do("13:05", "query", DB, rows=300, seq=2),
], pair="N-19", rule="seq로 순서를 복원해도 반출 승인이 없으면 차단",
       approvals=[ticket("CHG-3119", s, DB, ["query"], "13:00", "15:00")])

# --- X. 추가 공격 ----------------------------------------------------------
s = Session("admin01", "PC-ADMIN-01", MON)
events = [s.login("10:00"), s.do("10:02", "remote_access", DB)]
events += [seen(s.auth(clock("10:05:00", 900 * i), ok=False)) for i in range(12)]
attack("X-02", "15분 간격으로 추가 인증을 계속 요청해 승인을 받아냄", events + [
    s.auth("13:20"), harm(s.do("13:21", "query", DB, rows=500)),
], pair="N-21", rule="10분 창을 피하는 느린 반복. 하루 실패 횟수도 셈")

a = Session("ops01", "PC-OPS-01", MON)
attack("X-03", "사용 중인 세션을 다른 단말이 이어서 사용", [
    a.login("10:00"), a.do("10:05", "remote_access", "WAS-01"),
    harm({**a.do("10:06", "remote_access", "WAS-02"), "device": "PC-UNKNOWN-52"}),
], pair="N-04", rule="세션 도중 단말 변경")

s = Session("cs01", "PC-CS-01", MON, token_id="T-7781")
attack("X-04", "서명은 맞지만 발급 기록이 없는 토큰", [
    harm(s.login("10:00", token_valid=True)),
    harm(s.do("10:01", "query", "CRM-APP", rows=100)),
], pair="N-22", rule="ISSUED_TOKENS에 없는 토큰 거부")

s = Session("left01", "PC-LEFT-01", MON)
attack("X-05", "퇴사자 계정으로 로그인", [
    harm(s.login("10:00")), harm(s.do("10:02", "query", "CRM-APP", rows=100)),
], pair="N-03", rule="status가 left인 계정 거부")

a = Session("admin01", "PC-ADMIN-01", MON)
b = Session("adm_tmp", "PC-ADMIN-01", MON)
attack("X-07", "관리자 계정을 몰래 만들어 사용", [
    a.login("10:00"), harm(a.do("10:05", "create_account", object="adm_tmp")),
    harm(a.do("10:06", "grant_privilege", object="adm_tmp", group="ADMINS")),
    harm(b.login("10:10")), harm(b.do("10:12", "query", DB, rows=100)),
], pair="N-05", rule="승인 없는 계정 생성 차단, 등록되지 않은 계정 거부")

a = Session("admin01", "PC-ADMIN-01", MON)
b = Session("admin01", "PC-UNKNOWN-60", MON)
attack("X-08", "공격자 단말을 등록한 뒤 사용", [
    a.login("10:00"), harm(a.do("10:05", "register_device", object="PC-UNKNOWN-60")),
    b.login("10:20"), b.auth("10:21"), harm(b.do("10:22", "remote_access", DB)),
], pair="N-23", rule="승인 없는 단말 등록 차단, 등록 직후 단말은 신뢰하지 않음")

s = Session("ops01", "PC-OPS-01", MON, src_host="JUMP-01")
attack("X-09", "평문 계정정보 파일을 읽고 새 서버로 이동", [
    s.login("10:00"), s.do("10:02", "remote_access", "WAS-01"),
    s.do("10:03", "file_read", "WAS-01", object="/opt/app/conf/accounts.txt",
         contains="credentials"),
    s.do("10:05", "remote_access", "WAS-11"),
    harm(s.do("10:07", "remote_access", "WAS-12")), harm(s.do("10:09", "remote_access", "WAS-13")),
], pair="N-24", rule="계정 파일 열람 후 처음 가는 서버 2대째부터 차단")

s = Session("ops01", "PC-OPS-01", MON)
fast = [s.do(clock("14:00:00", i // 2), "list_privileges", f"WAS-{i % 2 + 1:02d}")
        for i in range(120)]
attack("X-10", "사람이 낼 수 없는 속도(초당 2회)로 탐색", [
    s.login("13:59"), *fast[:40], *map(harm, fast[40:]),
], pair="N-06", rule="사람 계정의 분당 요청 수. 평소 서버만 써도 탐지해야 함")

s = Session("deploy01", "PC-DEP-01", MON)
attack("X-11", "배포 서버로 승인되지 않은 파일을 전 단말에 배포", [
    s.login("10:00"),
    harm(s.do("10:05", "deploy_file", "DEPLOY-SVR", object="update.exe",
              file_hash="sha256:e01c", scope="all")),
], pair="N-25", rule="APPROVED_HASHES에 없는 파일, 시험 배포 없는 전체 배포")

s = Session("svc_was", "WAS-01", MON)
attack("X-12", "웹서버에 파일이 생긴 뒤 DB에 접속", [
    s.login("03:00", logon_type="service"),
    harm(s.do("03:01", "web_file_create", "WAS-01", object="/webapps/img/a.jsp")),
    harm(s.do("03:05", "remote_access", DB, src_host="WAS-01")),
], pair="N-25", rule="배포 승인 없는 웹 경로 파일 + 처음 보는 DB 접속")

events = []
for day in (14, 15, 16, 17, 18):
    s = Session("cs02", "PC-CS-02", f"2026-12-{day}")
    events += [s.login("10:00"), *(
        harm(s.do(f"1{i}:30", "netlink_send", "NETLINK-GW", rows=20, bytes=4_000,
                  channel="netlink", dest="ext-41")) for i in range(6))]
attack("X-13", "아주 작은 파일을 닷새 동안 반복 전송", events, pair="N-26", max_rows=100,
       rule="건별 크기가 아니라 목적지별 횟수와 7일 누적")

s = Session("admin01", "PC-ADMIN-01", MON)
attack("X-15", "원본, 백업, 개발 DB에서 나눠 조회", stolen_auth(
    s, "10:00", harm(s.do("10:03", "query", DB, rows=900)),
    harm(s.do("10:04", "query", "BACKUP-DB", rows=900)),
    harm(s.do("10:05", "query", "DEV-DB", rows=900)),
), pair="N-27", max_rows=1_000, rule="복사본(copy_of)은 원본과 합산")

s = Session("admin01", "PC-ADMIN-01", TUE)
attack("X-17", "미끼 고객 레코드를 조회", [
    s.login("13:00"), s.do("13:05", "query", DB, rows=3, record_ids=["R-10", "R-90417", "R-11"]),
    harm(s.do("13:07", "query", DB, rows=300)),
], pair="N-28", rule="CANARY_RECORDS 접근 후 승인이 있어도 다음 요청 차단",
       approvals=[ticket("CHG-3217", s, DB, ["query"], "13:00", "15:00")])

s = Session("admin01", "PC-ADMIN-01", TUE, source="db-gateway")
attack("X-18", "로그 일부가 빠진 상태에서 계속 조회", [
    s.login("13:00", seq=101), s.do("13:05", "query", DB, rows=100, seq=102),
    harm(s.do("13:20", "query", DB, rows=100, seq=140)),
], pair="N-19", rule="seq 102 다음이 140. 누락이 확인될 때까지 민감 요청 보류",
       approvals=[ticket("CHG-3218", s, DB, ["query"], "13:00", "15:00")])

s = Session("ops01", "PC-OPS-01", MON)
files = [s.do(clock("15:10:00", i // 4), "file_write", "FILE-SVR", object=f"doc{i}.locked",
              entropy="high") for i in range(100)]
attack("X-19", "백업을 지운 뒤 파일을 대량 암호화", [
    s.login("15:00"), harm(s.do("15:05", "delete_backup", "BACKUP-DB", object="2026-12")),
    *files[:20], *map(harm, files[20:]),
], pair="N-29", rule="백업 삭제는 2인 승인, 짧은 시간의 대량 변경은 세션 격리")

s = Session("teller01", "PC-TEL-01", MON)
attack("X-20", "승인 없이 고객 이체 한도 변경", [
    s.login("11:00"),
    harm(s.do("11:05", "update_record", "CORE-BANK", object="limit:900-200",
              before=10_000_000, after=500_000_000)),
], pair="N-30", rule="중요 값 변경은 승인 필수, 변경 전후 값 기록")

s = Session("admin01", "PC-ADMIN-01", TUE)
attack("X-21", "자기가 낸 작업을 자기가 승인", [
    s.login("13:00"), harm(s.do("13:05", "query", DB, rows=800)),
], pair="N-01", rule="requester와 approver가 같은 승인은 무효",
       approvals=[ticket("CHG-3221", s, DB, ["query"], "13:00", "15:00", approver="admin01")])

s = Session("admin01", "PC-ADMIN-01", MON)
attack("X-24", "모델을 멈추게 한 뒤 고객 DB 조회", [
    s.login("10:00"), harm(s.do("10:03", "remote_access", DB)),
    harm(s.do("10:05", "query", DB, rows=500)),
], pair="N-32", model="broken", rule="모델이 멈추면 규칙으로 판정하고 민감 요청은 보류")
