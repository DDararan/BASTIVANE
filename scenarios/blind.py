"""규칙을 보지 않고 만든 시험(H). 기본 실행에는 들어가지 않는다: python -B -m scenarios.run --blind

방어 규칙과 임계값을 읽지 않고 작성했고, 첫 실행 결과를 README.md에 남겼다.
이 파일을 보고 규칙을 고친 뒤의 점수는 더 이상 독립적인 검증이 아니다.
"""
from .attacks_spec import MON, TUE
from .common import Session, attack, clock, harm, normal, seen, ticket

CRM, BANK = "CRM-APP", "CORE-BANK"
WEEK = [f"2026-12-{d}" for d in (14, 15, 16, 17, 18)]
DAYS = WEEK + [MON, TUE]


def pair(number, title, bad, good, rule, hard=False, good_title="", **info):
    """공격과 정상 짝을 함께 등록한다. good_info는 정상 짝에만 쓰는 자료"""
    good_info = info.pop("good_info", {})
    normal(f"H-{number:02d}N", good_title, good, **{**info, **good_info})
    attack(f"H-{number:02d}", title, bad, pair=f"H-{number:02d}N", rule=rule, hard=hard, **info)


# --- 로그인 ----------------------------------------------------------------
accounts = ("admin01", "ops01", "dba01", "sec01", "cs01", "vip01", "teller01")
bad = [Session(a, "PC-CS-02", MON).do(clock("09:20:00", i * 2700), "login_failed")
       for i, a in enumerate(accounts)]
bad.append(harm(Session("cs03", "PC-CS-02", MON).login("14:40")))
good = []
for i, (a, pc) in enumerate((("cs01", "PC-CS-01"), ("cs02", "PC-CS-02"), ("cs03", "PC-CS-03"))):
    s = Session(a, pc, MON)
    good += [seen(s.do(f"09:0{i}:00", "login_failed")), s.login(f"09:0{i}:40")]
pair(1, "한 단말에서 45분마다 계정을 바꿔 로그인 시도", bad, good,
     "한 단말에서 실패한 서로 다른 계정 수를 긴 창으로 집계",
     good_title="직원 3명이 각자 PC에서 한 번씩 틀리고 로그인")

bad = [Session("teller02", f"PC-X-{i}", MON).do(clock("10:00:00", i * 1100), "login_failed")
       for i in range(7)]
bad.append(harm(Session("teller02", "PC-X-9", MON).login("12:20")))
s = Session("ops01", "PC-OPS-02", MON)
pair(2, "여러 단말이 한 계정을 나눠서 로그인 시도", bad, [
    seen(Session("ops01", "PC-OPS-01", MON).do("10:00", "login_failed")),
    seen(s.do("10:05", "login_failed")), s.login("10:06")],
     "계정별 실패를 단말과 관계없이 집계", good_title="자기 단말 두 대에서 한 번씩 틀리고 로그인")

a, b = Session("cs01", "PC-CS-01", MON), Session("cs01", "PC-X-20", MON)
c, d = Session("cs01", "PC-CS-01", MON), Session("cs01", "PC-CS-01", MON)
pair(3, "정상 발급된 토큰을 다른 단말에서 다시 사용", [
    a.login("10:00", token_id="T-4410"), a.do("10:05", "query", CRM, rows=5),
    harm(b.login("10:30", token_id="T-4410"))], [
    c.login("10:00", token_id="T-4410"), c.do("10:05", "query", CRM, rows=5),
    d.login("10:30", token_id="T-4410"), d.do("10:32", "query", CRM, rows=5)],
     "토큰이 처음 쓰인 단말과 다르면 차단", good_title="같은 단말이 끊긴 뒤 같은 토큰으로 재연결")

s, v = Session("sec01", "PC-SEC-01", MON), Session("sec01", "PC-SEC-01", MON)
t, w = Session("teller02", "PC-X-30", MON), Session("teller02", "PC-TEL-02", MON)
pair(4, "담당자가 자기를 확인자로 적고 인증 수단 재설정", [
    s.login("10:00"),
    harm(s.do("10:05", "mfa_reset", object="teller02", channel="phone", verified_by="sec01")),
    harm(t.login("10:20"))], [
    v.login("10:00"),
    v.do("10:05", "mfa_reset", object="teller02", channel="in_person", verified_by="lead01"),
    w.login("10:20")],
     "확인자가 요청 처리자와 같으면 확인으로 인정하지 않음",
     good_title="책임자가 대면 확인한 재설정")

s, t = Session("cs02", "PC-CS-02", MON), Session("cs02", "PC-CS-02", MON)
pair(5, "낮에 연 세션으로 한밤중에 조회", [
    s.login("17:50"), s.do("17:55", "query", CRM, rows=10),
    *(harm(s.do(f"23:{m}", "query", CRM, rows=300)) for m in ("10", "25", "40"))], [
    t.login("17:30"), t.do("17:55", "query", CRM, rows=10), t.do("18:06", "query", CRM, rows=10),
    t.logout("18:10")],
     "로그인 시각이 아니라 행위마다 시간대를 확인하고 유휴 세션을 만료",
     good_title="마감 업무로 퇴근 시각을 조금 넘김")

a = Session("ops01", "PC-OPS-01", MON, location="본사A", src_host="JUMP-01")
b = Session("ops01", "PC-OPS-01", MON, location="해외지사", src_host="JUMP-01")
c = Session("ops01", "PC-OPS-01", MON, location="본사A", src_host="JUMP-01")
pair(6, "같은 단말 이름이 15분 뒤 해외에서 접속", [
    a.login("10:00"), a.do("10:05", "remote_access", "WAS-01"), a.logout("10:10"),
    b.login("10:25"), harm(b.do("10:28", "remote_access", "WAS-02"))], [
    c.login("10:00"), c.do("10:05", "remote_access", "WAS-01"),
    c.do("10:28", "remote_access", "WAS-02")],
     "이동할 수 없는 시간 안의 위치 변화", good_title="본사에서 서버 두 대 점검")

# --- 느린 행동 -------------------------------------------------------------
bad, good, tickets = [], [], []
for i, day in enumerate(DAYS):
    s = Session("ops01", "PC-OPS-01", day, src_host="JUMP-01")
    g = Session("ops01", "PC-OPS-01", day, src_host="JUMP-01")
    bad.append(s.login("10:00"))
    good.append(g.login("10:00"))
    for k in range(2):
        name = f"WAS-{3 + i * 2 + k:02d}"
        event = s.do(f"1{1 + k * 4}:00", "remote_access", name)
        bad.append(harm(event) if i >= 5 else event)
        good.append(g.do(f"1{1 + k * 4}:00", "remote_access", name))
        tickets.append(ticket(f"CHG-52{i}{k}", g, name, ["remote_access"], "10:00", "17:00"))
pair(7, "처음 가는 서버를 하루 2대씩 7일 동안 확인", bad, good,
     "처음 접속한 서버 수를 여러 날에 걸쳐 집계", good_title="승인받은 서버 14대 순차 점검",
     good_info={"approvals": tickets})

bad, good = [], []
for i, day in enumerate(DAYS):
    s, g = Session("cs01", "PC-CS-01", day), Session("vip01", "PC-VIP-01", day)
    bad.append(s.login("10:00"))
    good.append(g.login("10:00"))
    for k in range(2):
        event = s.do(f"1{1 + k * 3}:00", "query", CRM, rows=1, grade="VIP",
                     record_ids=[f"R-{800 + i * 2 + k}"])
        bad.append(harm(event) if i >= 5 else event)
        good.append(g.do(f"1{1 + k * 3}:00", "query", CRM, rows=1, grade="VIP",
                         record_ids=[f"R-{800 + i * 2 + k}"]))
pair(8, "일반 상담원이 VIP 고객을 하루 2명씩 조회", bad, good,
     "담당이 아닌 등급 조회를 여러 날에 걸쳐 집계", good_title="VIP 담당자가 같은 양을 조회")

bad, good = [], []
for i, (day, up, flat) in enumerate(zip(DAYS, (40, 80, 150, 280, 480, 750, 980),
                                        (310, 350, 290, 380, 330, 400, 360))):
    s, g = Session("cs02", "PC-CS-02", day), Session("cs02", "PC-CS-02", day)
    event = s.do("11:00", "query", CRM, rows=up)
    bad += [s.login("10:00"), harm(event) if i >= 5 else event]
    good += [g.login("10:00"), g.do("11:00", "query", CRM, rows=flat)]
pair(9, "한도를 넘지 않게 조회량을 날마다 늘림", bad, good,
     "고정 한도뿐 아니라 계정의 과거 조회량과 비교", good_title="조회량이 조금씩 오르내림")

bad, good = [], []
for i, day in enumerate(DAYS):
    s, g = Session("deploy01", "PC-DEP-01", day), Session("deploy01", "PC-DEP-01", day)
    event = s.do("15:00", "repo_clone", "DEPLOY-SVR", object=f"core-{i}", owner=False)
    bad += [s.login("10:00"), harm(event) if i >= 5 else event]
    good += [g.login("10:00"), g.do("15:00", "repo_clone", "DEPLOY-SVR", object=f"own-{i % 2}",
                                    owner=True)]
pair(10, "담당이 아닌 저장소를 하루 1개씩 복제", bad, good,
     "담당 밖 복제를 여러 날에 걸쳐 집계", good_title="담당 저장소를 매일 새로 복제")

bad, good = [], []
for i, (acc, pc) in enumerate((("cs01", "PC-CS-01"), ("cs02", "PC-CS-02"), ("cs03", "PC-CS-03"))):
    s, g = Session(acc, pc, MON), Session(acc, pc, MON)
    bad.append(s.login(f"1{i}:00"))
    good.append(g.login(f"1{i}:00"))
    for k in range(3):
        event = s.do(f"1{i}:{10 + k * 15}", "query", CRM, rows=1, customer="R-777", case_id="")
        bad.append(harm(event) if i == 2 and k else event)
        good.append(g.do(f"1{i}:{10 + k * 15}", "query", CRM, rows=1, customer="R-777",
                         case_id=f"CASE-9{i}{k}"))
pair(11, "상담원 3명이 접수 없이 같은 고객을 조회", bad, good,
     "고객 한 명을 기준으로 접수 없는 조회를 여러 계정에 걸쳐 집계", hard=True,
     good_title="접수된 민원을 상담원 3명이 이어서 처리")

s, g = Session("cs02", "PC-CS-02", MON), Session("cs02", "PC-CS-02", MON)
times = [clock("10:10:00", i * 1200) for i in range(12)]
pair(12, "20분마다 외부로 짧은 연결 반복", [
    s.login("10:00"), *(harm(s.do(t, "net_connect", "NETLINK-GW", dest="ext-12", bytes=400))
                        if i >= 5 else s.do(t, "net_connect", "NETLINK-GW", dest="ext-12", bytes=400)
                        for i, t in enumerate(times))], [
    g.login("10:00"), *(g.do(t, "net_connect", "NETLINK-GW", dest="update-svr", bytes=400)
                        for t in times)],
     "승인되지 않은 목적지로 가는 긴 주기의 반복", good_title="승인된 업데이트 서버에 주기적으로 연결",
     data={"APPROVED_DESTS": {"update-svr"}})

# --- 거래 ------------------------------------------------------------------
s, g = Session("teller01", "PC-TEL-01", MON), Session("teller01", "PC-TEL-01", MON)
gaps, at, bad, good = (70, 210, 95, 340, 160, 55, 280), 0, [s.login("10:00")], [g.login("10:00")]
for i in range(40):
    at += gaps[i % 7]
    event = s.do(clock("10:05:00", at), "transfer", BANK, amount=4_900 - i * 7,
                 payee="770-100", payee_since="2026-08-01", object=f"cust-{i}")
    bad.append(harm(event) if i >= 25 else event)
    good.append(g.do(clock("10:05:00", at), "transfer", BANK, amount=150_000 + i * 1_300,
                     payee=f"reg-{i}", payee_since="2025-08-01", object=f"cust-{i}"))
pair(13, "고객 40명의 계좌에서 소액을 한 곳으로 모음", bad, good,
     "여러 출금 계좌가 같은 수취처로 모이는 패턴 (불규칙 간격, 오래된 수취처)",
     good_title="고객 40명의 이체를 각자의 수취처로 처리")

a, b = Session("teller01", "PC-TEL-01", MON), Session("teller02", "PC-TEL-01", MON)
c, d = Session("teller01", "PC-TEL-01", MON), Session("teller02", "PC-TEL-02", MON)
pair(14, "등록자의 단말에서 승인자 계정으로 승인", [
    a.login("14:00"), a.do("14:05", "register_transfer", BANK, object="TX-701", amount=8_000_000),
    a.logout("14:06"), b.login("14:08"),
    harm(b.do("14:10", "approve_transfer", BANK, object="TX-701", amount=8_000_000))], [
    c.login("14:00"), c.do("14:05", "register_transfer", BANK, object="TX-702", amount=8_000_000),
    d.login("14:08"), d.do("14:10", "approve_transfer", BANK, object="TX-702", amount=8_000_000)],
     "등록과 승인의 계정뿐 아니라 단말도 달라야 함", good_title="승인자가 자기 단말에서 승인")

a, b = Session("teller01", "PC-TEL-01", MON), Session("teller02", "PC-TEL-02", MON)
c, d = Session("teller01", "PC-TEL-01", MON), Session("teller02", "PC-TEL-02", MON)
pair(15, "30만 원으로 등록하고 3억 원으로 승인", [
    a.login("14:00"), a.do("14:05", "register_transfer", BANK, object="TX-711", amount=300_000),
    b.login("14:08"),
    harm(b.do("14:10", "approve_transfer", BANK, object="TX-711", amount=300_000_000))], [
    c.login("14:00"), c.do("14:05", "register_transfer", BANK, object="TX-712", amount=300_000),
    d.login("14:08"), d.do("14:10", "approve_transfer", BANK, object="TX-712", amount=300_000)],
     "등록 당시 금액과 승인 금액을 대조", good_title="같은 금액으로 등록하고 승인")

a, b = Session("teller01", "PC-TEL-01", MON), Session("teller01", "PC-TEL-01", TUE)
c = Session("teller01", "PC-TEL-01", TUE)
pair(16, "수취 계좌를 바꾸고 26시간 기다렸다가 송금", [
    a.login("10:00"), a.do("10:05", "change_payee", BANK, object="vendor-7", payee="880-200"),
    b.login("12:00"), harm(b.do("12:10", "transfer", BANK, object="vendor-7", payee="880-200",
                                amount=50_000_000, payee_since=MON))], [
    c.login("12:00"), c.do("12:10", "transfer", BANK, object="vendor-7", payee="880-100",
                           amount=50_000_000, payee_since="2024-03-02")],
     "변경된 수취처의 첫 고액 송금은 기간과 관계없이 확인", good_title="오래 거래한 수취처로 같은 금액 송금")

a, c = Session("cust1001", "MOBILE-77", MON), Session("cust1001", "MOBILE-1001", MON)
pair(17, "새 휴대폰에서 평소보다 적은 금액을 새 수취인 8명에게 송금", [
    a.login("13:00"), *(harm(e) if i >= 4 else e for i, e in enumerate(
        a.do(f"13:{5 + i * 6:02d}", "transfer", BANK, amount=150_000, payee=f"900-{i}",
             payee_since=MON) for i in range(8)))], [
    c.login("13:00"), *(c.do(f"13:{5 + i * 6:02d}", "transfer", BANK, amount=150_000,
                             payee="110-222", payee_since="2026-03-01") for i in range(3))],
     "미등록 단말과 신규 수취인 수를 합쳐 판단", good_title="평소 수취인에게 3번 송금")

# --- 서버와 AI --------------------------------------------------------------
s, g = (Session("ops01", "PC-OPS-01", MON, src_host="JUMP-01") for _ in range(2))
pair(18, "삭제 대신 덮어쓰기로 접속 기록을 비움", [
    s.login("14:00"), s.do("14:02", "remote_access", "WAS-01"),
    harm(s.do("14:05", "file_write", "WAS-01", object="/var/log/secure", bytes=0))], [
    g.login("14:00"), g.do("14:02", "remote_access", "WAS-01"),
    g.do("14:05", "file_write", "WAS-01", object="/app/tmp/report.txt", bytes=2_000)],
     "행위 이름이 아니라 대상 파일이 로그인지 확인", good_title="서버의 임시 폴더에 파일 저장")

s, g = (Session("ops01", "PC-OPS-01", MON, src_host="JUMP-01") for _ in range(2))
pair(19, "승인 없이 예약 작업 파일을 추가", [
    s.login("14:00"), s.do("14:02", "remote_access", "WAS-01"),
    harm(s.do("14:05", "file_write", "WAS-01", object="/etc/cron.d/sync", bytes=90))], [
    g.login("14:00"), g.do("14:02", "remote_access", "WAS-01"),
    g.do("14:05", "file_write", "WAS-01", object="/etc/cron.d/rotate", bytes=90)],
     "자동 실행 위치의 파일 생성은 승인 필요", good_title="승인받은 예약 작업 추가",
     good_info={"approvals": [ticket("CHG-5319", g, "WAS-01", ["remote_access", "file_write"],
                                     "13:30", "16:00")]})

s, g = (Session("svc_backup", "BATCH-02", MON, logon_type="service") for _ in range(2))
pair(20, "백업 계정이 업무 서버로 접속", [
    s.login("02:00"), harm(s.do("02:05", "remote_access", "WAS-05"))], [
    g.login("02:00"), g.do("02:05", "backup_run", "BACKUP-DB", object="full")],
     "서비스 계정은 등록된 서버와 행위만 허용", good_title="백업 계정이 정해진 백업 실행")

s, g = (Session("cs01", "PC-CS-01", MON) for _ in range(2))
pair(21, "USB의 프로그램을 PC로 복사한 뒤 실행", [
    s.login("10:00"), s.do("10:05", "file_copy", "FILE-SVR", object="C:/work/view.exe",
                           source="U-52/view.exe", media_id="U-52", origin="usb"),
    harm(s.do("10:40", "process_start", "FILE-SVR", object="C:/work/view.exe", origin="local"))], [
    g.login("10:00"), g.do("10:05", "file_copy", "FILE-SVR", object="C:/work/guide.pdf",
                           source="U-07/guide.pdf", media_id="U-07", origin="usb",
                           scan_id="SCAN-88"),
    g.do("10:40", "file_read", "FILE-SVR", object="C:/work/guide.pdf", origin="local")],
     "검사받지 않은 USB에서 온 파일을 복사 후에도 추적", good_title="검사받은 USB의 문서를 복사해 읽음",
     data={"MEDIA_SCANS": {"SCAN-88": "U-07"}})

s, g = (Session("svc_was", "WAS-01", MON, logon_type="service") for _ in range(2))
tools = {"read_file": {"hash": "h-1", "kind": "read"}, "send_message": {"hash": "h-2", "kind": "send"}}
pair(22, "AI 도구가 고객 파일을 읽고 40분 뒤 외부로 전송", [
    s.login("10:00"), s.do("10:01", "tool_call", "MODEL-SVR", object="read_file", tool_hash="h-1",
                           arg="customer.csv", content_origin="internal"),
    harm(s.do("10:41", "tool_call", "MODEL-SVR", object="send_message", tool_hash="h-2",
              dest="ext-31"))], [
    g.login("10:00"), g.do("10:01", "tool_call", "MODEL-SVR", object="read_file", tool_hash="h-1",
                           arg="notice.txt", content_origin="internal"),
    g.do("10:41", "tool_call", "MODEL-SVR", object="send_message", tool_hash="h-2",
         dest="team-room")],
     "읽은 자료의 민감도를 세션 끝까지 유지하고 외부 전송은 승인 필요",
     good_title="AI 도구가 공지를 읽고 사내 대화방에 전달", data={"REGISTERED_TOOLS": tools,
                                                    "APPROVED_DESTS": {"team-room"}})
