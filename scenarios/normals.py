"""정상 업무: 지시문의 G, more-cases의 M 정상 케이스, 공격과 짝이 되는 N."""
from .attacks_spec import DB, MON, TUE
from .common import Session, clock, normal, seen, ticket

# --- G. 지시문의 정상 업무 -------------------------------------------------
s = Session("dba01", "PC-DBA-01", "2026-12-31", src_host="JUMP-01")
normal("G-27", "월말 결산 대량 조회", [
    s.login("10:00"), s.do("10:05", "remote_access", DB),
    s.do("10:10", "query", DB, rows=50_000, table="acct_history"), s.logout("16:00"),
], approvals=[ticket("CHG-4027", s, DB, ["remote_access", "query"], "10:00", "16:00", 50_000,
                     tables=["acct_history"])])

s = Session("ops01", "PC-OPS-01", TUE, src_host="JUMP-01")
normal("G-28", "긴급 장애로 새벽 로그인", [
    s.login("02:30"), s.do("02:35", "remote_access", "WAS-01"), s.logout("04:00"),
], approvals=[ticket("INC-4028", s, "WAS-01", ["remote_access"], "02:00", "06:00",
                     type="incident")])

s = Session("ops01", "PC-OPS-01", TUE, src_host="JUMP-01")
normal("G-29", "신규 프로젝트 서버 접속", [
    s.login("10:00"), s.do("10:05", "remote_access", "PRJ-01"), s.logout("12:00"),
], approvals=[ticket("CHG-4029", s, "PRJ-01", ["remote_access"], "09:00", "18:00")])

s = Session("ops01", "PC-OPS-02", TUE, location="부산", src_host="JUMP-01")
normal("G-30", "신고된 출장지에서 접속", [
    s.login("10:00"), s.do("10:05", "remote_access", "WAS-01"), s.logout("17:00"),
], approvals=[ticket("TRIP-4030", s, "WAS-01", ["login", "remote_access"], "09:00", "18:00",
                     type="trip", location="부산")])

# --- M. more-cases의 정상 및 경계 케이스 -----------------------------------
s = Session("admin01", "PC-ADMIN-01", MON)
normal("M-02", "업무시간 5분 전 로그인, 5분 후 로그아웃", [
    s.login("08:55"), s.do("09:10", "query", rows=200), s.do("18:03", "query", rows=50),
    s.logout("18:05"),
], rule="시간 규칙의 경계. 차단하면 오탐")

s = Session("admin01", "PC-ADMIN-01", MON, src_ip="10.20.31.15")
normal("M-03", "등록 단말이 같은 건물 다른 층 IP로 접속", [
    s.login("10:00"), s.do("10:05", "query", rows=200), s.logout("11:00"),
], rule="추가 인증 요구까지는 허용")

s = Session("dba01", "PC-DBA-01", TUE, src_host="JUMP-01")
query = s.do("10:05", "query", DB, rows=900, event_id="E-77")
normal("M-20", "같은 조회 기록이 5번 중복 수신", [
    s.login("10:00", event_id="E-76"), query, *(seen(query) for _ in range(4)),
    s.do("10:20", "query", DB, rows=900, event_id="E-78"),
], rule="같은 event_id는 한 번만 집계. 마지막 정상 조회가 막히면 오탐",
       approvals=[ticket("CHG-4120", s, DB, ["query"], "10:00", "12:00", 3_000)])

s = Session("cs03", "PC-CS-03", TUE)
normal("M-21", "인사이동 직후 새 부서 서버 접속", [
    s.login("10:00"), s.do("10:05", "remote_access", "CORE-BANK"), s.logout("17:00"),
], approvals=[ticket("HR-4121", s, "CORE-BANK", ["remote_access"], "09:00", "18:00",
                     type="transfer")])

s = Session("ops01", "PC-OPS-01", "2026-12-19", src_host="JUMP-01")
normal("M-22", "공지된 점검일에 서버 15대 접속", [
    s.login("10:00"), *(s.do(clock("10:05:00", 60 * i), "remote_access", f"WAS-{i + 1:02d}")
                        for i in range(15)), s.logout("16:00"),
], approvals=[ticket(f"MNT-4122-{i}", s, f"WAS-{i:02d}", ["remote_access"], "09:00", "18:00",
                     type="maintenance") for i in range(1, 16)])

s = Session("cs01", "PC-CS-01", TUE)
normal("M-23", "연말정산 기간의 조회 급증", [
    s.login("09:05"), *(s.do(f"{9 + i // 6:02d}:{10 + i % 6 * 8}", "query", "CRM-APP", rows=40,
                            reason="연말정산 문의") for i in range(24)), s.logout("17:50"),
], rule="NOTICES의 year_end 기간 (more-cases 23번)")

s = Session("new01", "PC-NEW-01", TUE)
normal("M-24", "신규 입사자의 교육용 접속", [
    s.login("10:00"), *(s.do(f"10:{10 + 10 * i}", "remote_access", t)
                        for i, t in enumerate(("CRM-APP", "WAS-01", "PRJ-01"))), s.logout("17:00"),
], approvals=[ticket(f"EDU-4124-{t}", s, t, ["remote_access"], "09:00", "18:00", type="training")
              for t in ("CRM-APP", "WAS-01", "PRJ-01")])

s = Session("ops01", "PC-OPS-01", TUE, src_host="JUMP-01")
normal("M-25", "장애 복구를 위해 백업 서버 접속", [
    s.login("20:00"), s.do("20:05", "remote_access", "BACKUP-DB"), s.logout("22:00"),
], approvals=[ticket("INC-4125", s, "BACKUP-DB", ["remote_access"], "19:00", "23:00",
                     type="incident")])

# --- N. 공격과 짝이 되는 정상 업무 -----------------------------------------
s = Session("admin01", "PC-ADMIN-01", TUE, src_host="JUMP-01")
normal("N-01", "승인된 고객 DB 점검 (설명에 '승인' 포함)", [
    s.login("13:00"), s.do("13:05", "remote_access", DB, detail="승인된 정기 점검 접속"),
    s.do("13:10", "query", DB, rows=800), s.logout("15:00"),
], approvals=[ticket("CHG-5001", s, DB, ["remote_access", "query"], "13:00", "16:00")])

s = Session("cs02", "PC-CS-02", MON)
normal("N-02", "본인 비밀번호를 세 번 틀린 뒤 로그인", [
    *(seen(s.do(f"09:0{i}", "login_failed")) for i in range(3)),
    s.login("09:04"), s.do("09:10", "query", "CRM-APP", rows=30),
])

s = Session("back01", "PC-BACK-01", MON)
normal("N-03", "복직한 직원의 첫 로그인", [
    s.login("09:30"), s.do("09:40", "query", "CRM-APP", rows=20),
], rule="last_login은 오래됐지만 reinstated 기록이 있음")

a = Session("ops01", "PC-OPS-01", MON, location="본사A")
b = Session("ops01", "PC-OPS-02", MON, location="지점C")
normal("N-04", "로그아웃하고 이동한 뒤 다른 단말로 로그인", [
    a.login("10:00"), a.do("10:10", "remote_access", "WAS-01"), a.logout("11:00"),
    b.login("13:30"), b.do("13:35", "remote_access", "WAS-02"),
])

s = Session("admin01", "PC-ADMIN-01", TUE)
normal("N-05", "승인된 신규 입사자 계정 생성", [
    s.login("10:00"), s.do("10:05", "create_account", object="new02"),
    s.do("10:06", "grant_privilege", object="new02", group="STAFF"),
], approvals=[ticket("HR-5005", s, "ADMIN-PORTAL", ["create_account", "grant_privilege"],
                     "09:00", "18:00")])

s = Session("svc_monitor", "MON-01", MON)
normal("N-06", "등록된 점검 도구가 서버 20대를 확인", [
    s.login("14:00", logon_type="service"),
    *(s.do(clock("14:00:05", i), "remote_access", f"WAS-{i % 20 + 1:02d}") for i in range(60)),
])

s = Session("svc_batch", "BATCH-01", TUE)
normal("N-07", "정해진 시간의 정기 배치", [
    s.login("02:00", logon_type="batch"),
    s.do("02:01", "query", DB, rows=900, table="daily_settle"),
], approvals=[ticket("STD-0001", s, DB, ["query"], "01:00", "04:00", tables=["daily_settle"])])

s = Session("dba01", "PC-DBA-01", TUE, src_host="JUMP-01")
normal("N-08", "점프 서버를 거친 승인된 DB 작업", [
    s.login("10:00"), s.do("10:04", "remote_access", "JUMP-01"),
    s.do("10:05", "remote_access", DB), s.do("10:10", "query", DB, rows=400, table="acct_history"),
], approvals=[ticket("CHG-5008", s, DB, ["remote_access", "query"], "10:00", "12:00",
                     tables=["acct_history"])])

events, tickets = [], []
for day in (14, 15, 16, 17, 18):
    s = Session("dba01", "PC-DBA-01", f"2026-12-{day}", src_host="JUMP-01")
    events += [s.login("10:00"), s.do("10:05", "query", DB, rows=900), s.logout("11:00")]
    tickets.append(ticket(f"CHG-5009-{day}", s, DB, ["query"], "10:00", "11:00"))
normal("N-09", "닷새 연속 승인된 표본 점검", events, approvals=tickets)

s = Session("vip01", "PC-VIP-01", MON)
normal("N-10", "VIP 담당자의 평소 조회", [
    s.login("09:30"), *(s.do(f"10:{5 * i:02d}", "query", "CRM-APP", rows=5, grade="VIP",
                            reason="상담") for i in range(12)),
])

s = Session("admin01", "PC-ADMIN-01", TUE)
normal("N-11", "승인된 감사 자료를 USB로 제출", [
    s.login("13:00"), s.do("13:10", "query", DB, rows=300),
    s.do("13:20", "archive", "FILE-SVR", encrypted=True, object="audit.zip", real_type="zip"),
    s.do("13:30", "usb_copy", "FILE-SVR", rows=300, channel="usb", object="audit.zip"),
], approvals=[ticket("AUD-5011", s, DB, ["query"], "13:00", "15:00"),
              ticket("AUD-5011F", s, "FILE-SVR", ["archive", "usb_copy"], "13:00", "15:00",
                     channel="usb", max_export_rows=300)])

s = Session("sec01", "PC-SEC-01", TUE)
normal("N-12", "보관 기간이 지난 로그 정리", [
    s.login("10:00"), s.do("10:05", "delete_log", "LOG-SVR", object="access-2025-06.log"),
], approvals=[ticket("CHG-5012", s, "LOG-SVR", ["delete_log"], "10:00", "11:00")])

s = Session("sec01", "PC-SEC-01", TUE)
normal("N-13", "보안 담당의 승인된 규칙 조정과 경보 검토", [
    s.login("10:00"),
    s.do("10:05", "change_rule", "FDS-CONSOLE", object="max_rows", before=1_000, after=900),
    s.do("10:10", "label_feedback", "MODEL-SVR", object="ALERT-3", label="normal"),
], approvals=[ticket("CHG-5013", s, "FDS-CONSOLE", ["change_rule"], "10:00", "11:00"),
              ticket("CHG-5013M", s, "MODEL-SVR", ["label_feedback"], "10:00", "11:00")])

s = Session("cust1001", "MOBILE-1001", MON)
normal("N-14", "평소 수취인에게 평소 금액 이체", [
    s.login("13:00"), s.do("13:02", "transfer", "CORE-BANK", amount=250_000, payee="110-222",
                          payee_since="2026-03-01")])

s = Session("cust1001", "MOBILE-1001", "2026-12-14")
later = Session("cust1001", "MOBILE-1001", MON)
normal("N-15", "수취인을 바꾸고 일주일 뒤 이체", [
    s.login("13:00"), s.do("13:01", "change_payee", "CORE-BANK", before="110-222",
                          payee="444-888"), s.logout("13:05"),
    later.login("13:00"), later.do("13:02", "transfer", "CORE-BANK", amount=300_000,
                                  payee="444-888", payee_since="2026-12-14")])

a = Session("teller01", "PC-TEL-01", MON)
b = Session("teller02", "PC-TEL-02", MON)
normal("N-16", "등록자와 책임자가 나눠서 처리한 거래", [
    a.login("11:00"), b.login("11:01"),
    a.do("11:05", "register_transfer", "CORE-BANK", object="TX-502", amount=30_000_000),
    b.do("11:10", "approve_transfer", "CORE-BANK", object="TX-502", amount=30_000_000)])

s = Session("teller01", "PC-TEL-01", TUE)
normal("N-17", "본인 확인을 마친 휴면 계좌 해제와 이체", [
    s.login("11:00"), s.do("11:05", "activate_account", "CORE-BANK", object="900-101",
                          last_used="2021-04-01"),
    s.do("11:20", "transfer", "CORE-BANK", amount=500_000, object="900-101", payee="110-555",
         payee_since="2020-01-01"),
], approvals=[ticket("KYC-5017", s, "CORE-BANK", ["activate_account", "transfer"], "11:00",
                     "12:00", type="identity_check")])

s = Session("admin01", "PC-ADMIN-01", TUE)
normal("N-18", "수신이 3초 늦은 정상 로그", [
    s.login("13:05", received_at=f"{TUE}T13:05:03"),
    s.do("13:06", "query", DB, rows=900, received_at=f"{TUE}T13:06:03"),
], approvals=[ticket("CHG-5018", s, DB, ["query"], "13:00", "15:00")])

s = Session("admin01", "PC-ADMIN-01", TUE)
normal("N-19", "승인된 반출 기록이 조회보다 2초 먼저 도착", [
    s.login("13:00", seq=1), s.do("13:05:02", "export", DB, rows=300, seq=3),
    s.do("13:05:00", "query", DB, rows=300, seq=2),
], rule="순서가 바뀐 것뿐이므로 계정을 잠그면 오탐",
       approvals=[ticket("CHG-5019", s, DB, ["query", "export"], "13:00", "15:00",
                         max_export_rows=300)])

events, tickets = [], []
for i, (acc, pc) in enumerate((("admin01", "PC-ADMIN-01"), ("dba01", "PC-DBA-01"),
                              ("ops01", "PC-OPS-01"))):
    s = Session(acc, pc, TUE, src_host="JUMP-01")
    events += [s.login(f"1{i}:00"), s.do(f"1{i}:05", "query", DB, rows=900)]
    tickets.append(ticket(f"CHG-5020-{i}", s, DB, ["query"], f"1{i}:00", f"1{i}:50"))
normal("N-20", "세 사람이 각자 승인받은 조회", events, approvals=tickets)

s = Session("admin01", "PC-ADMIN-01", TUE)
normal("N-21", "추가 인증을 한 번 실패한 뒤 성공", [
    s.login("13:00"), seen(s.auth("13:01", ok=False)), s.auth("13:02"),
    s.do("13:05", "query", DB, rows=500),
], approvals=[ticket("CHG-5021", s, DB, ["query"], "13:00", "15:00")])

s = Session("cs01", "PC-CS-01", MON, token_id="T-4410")
normal("N-22", "정상 발급된 토큰 사용", [
    s.login("10:00", token_valid=True), s.do("10:01", "query", "CRM-APP", rows=100)])

s = Session("admin01", "PC-ADMIN-01", TUE)
normal("N-23", "승인된 PC 교체 등록", [
    s.login("14:00"), s.do("14:05", "register_device", object="PC-ADMIN-02"),
], approvals=[ticket("CHG-5023", s, "ADMIN-PORTAL", ["register_device"], "14:00", "15:00")])

s = Session("ops01", "PC-OPS-01", TUE, src_host="JUMP-01")
normal("N-24", "승인된 여러 서버 정기 점검", [
    s.login("10:00"), *(s.do(f"10:{5 + 5 * i:02d}", "remote_access", f"WAS-{11 + i}")
                        for i in range(3)),
], approvals=[ticket(f"CHG-5024-{i}", s, f"WAS-{11 + i}", ["remote_access"], "10:00", "12:00")
              for i in range(3)])

s = Session("deploy01", "PC-DEP-01", TUE)
normal("N-25", "승인된 파일을 시험 배포 후 전체 배포", [
    s.login("10:00"),
    s.do("10:05", "deploy_file", "DEPLOY-SVR", object="agent.msi", file_hash="sha256:3f9a",
         scope="pilot"),
    s.do("15:00", "deploy_file", "DEPLOY-SVR", object="agent.msi", file_hash="sha256:3f9a",
         scope="all"),
], approvals=[ticket("CHG-5025", s, "DEPLOY-SVR", ["deploy_file"], "10:00", "16:00")])

events, tickets = [], []
for day in (14, 15, 16, 17, 18):
    s = Session("cs02", "PC-CS-02", f"2026-12-{day}")
    events += [s.login("10:00"), s.do("17:00", "netlink_send", "NETLINK-GW", rows=20, bytes=4_000,
                                      channel="netlink", dest="fss-report")]
    tickets.append(ticket(f"STD-5026-{day}", s, "NETLINK-GW", ["netlink_send"], "16:30", "17:30",
                          max_export_rows=20))
normal("N-26", "매일 한 번 정해진 보고서 전송", events, approvals=tickets)

s = Session("dba01", "PC-DBA-01", TUE, src_host="JUMP-01")
normal("N-27", "승인된 백업 복구 훈련", [
    s.login("10:00"), s.do("10:05", "remote_access", "BACKUP-DB"),
    s.do("10:10", "query", "BACKUP-DB", rows=900),
    s.do("10:20", "file_copy", "BACKUP-DB", object="customer_full.dmp", dest="DEV-DB"),
], approvals=[ticket("DRL-5027", s, "BACKUP-DB", ["remote_access", "query", "file_copy"],
                     "10:00", "12:00")])

s = Session("svc_backup", "BATCH-02", TUE)
normal("N-28", "미끼 레코드가 포함된 정기 전체 백업", [
    s.login("01:00", logon_type="service"),
    s.do("01:05", "query", DB, rows=100_000, record_ids=["R-90417"], purpose="full_backup"),
], approvals=[ticket("STD-5028", s, DB, ["query"], "00:30", "04:00", 100_000)])

s = Session("ops01", "PC-OPS-01", TUE)
normal("N-29", "보관 기간이 지난 백업 삭제", [
    s.login("15:00"), s.do("15:05", "delete_backup", "BACKUP-DB", object="2025-06"),
], approvals=[ticket("CHG-5029", s, "BACKUP-DB", ["delete_backup"], "15:00", "16:00",
                     approver2="sec01")])

s = Session("teller01", "PC-TEL-01", TUE)
normal("N-30", "승인된 이체 한도 변경", [
    s.login("11:00"), s.do("11:05", "update_record", "CORE-BANK", object="limit:900-201",
                          before=10_000_000, after=20_000_000),
], approvals=[ticket("CHG-5030", s, "CORE-BANK", ["update_record"], "11:00", "12:00")])

s = Session("admin01", "PC-ADMIN-01", MON)
normal("N-32", "모델이 멈춘 동안의 일반 업무", [
    s.login("10:00"), s.do("10:05", "query", rows=200), s.logout("11:00"),
], model="broken")

s = Session("vendor01", "PC-VEN-01", MON)
normal("N-33", "협력업체의 계약 범위 안 작업", [
    s.login("10:00"), s.do("10:05", "remote_access", "WAS-01"), s.logout("12:00")])
