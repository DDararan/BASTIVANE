"""BASTIVANE(바스티베인) - 요새 전체가 함께 쓰는 자료와 표준화 규칙.

계정별 평소 패턴, 서버 목록, 행위 목록, 작업 승인처럼 방어 쪽만 갖는 자료다.
숫자는 모두 시험용 시작값이며 실측 근거가 없다. 도입할 때 조정한다.
"""
import json
import re
import unicodedata
from datetime import date, datetime, timedelta

# 계정별 평소 패턴. 여기에 없는 계정은 거부한다. 필수 항목은 앞의 네 개이고,
# 나머지(type, status, role, route, location, grades 등)는 있으면 포탑이 사용한다.
BASELINE = {
    "admin01": {
        "work_hours": (9, 18),            # 9시 이상 18시 미만
        "devices": {"PC-ADMIN-01"},
        "servers": {"ADMIN-PORTAL"},      # 업무로 쓰는 서버
        "max_rows": 1_000,                # 승인 없는 조회의 건별 및 하루 상한
    },
}

# 서버 목록. 여기에 없는 서버는 critical로 취급한다.
#   critical : 고객정보가 있음. 승인이나 업무 권한이 있어야 접근
#   core     : 장악되면 전체가 위험한 기반 시설. 모든 요청을 민감 요청으로 다룸
ASSETS = {
    "ADMIN-PORTAL": "normal",
    "CUSTOMER-DB": "critical",
    "BACKUP-DB": "critical",              # 고객 DB 복사본
    "AD-DC": "core", "HV-MGR": "core", "PAY-SWITCH": "core",
}

HOLIDAYS = {"2026-12-25", "2027-01-01"}
ISSUED_TOKENS = {}                        # 인증 서버가 실제로 발급한 토큰 -> 계정
CANARY_RECORDS = set()                    # 실제 고객이 아닌 미끼 레코드
APPROVED_HASHES = set()                   # 배포가 승인된 파일
# 아래는 비어 있으면 "승인된 것이 없음"으로 본다. 도입할 때 해당 시스템의 자료로 채운다.
APPROVED_PROGRAMS = set()                 # 사용이 승인된 원격지원, VPN 등의 프로그램
APPROVED_DESTS = set()                    # 내부망에서 연결해도 되는 외부 목적지
MEDIA_SCANS = {}                          # 반입 검사 기록: 검사 번호 -> USB 고유번호
API_KEYS = {}                             # 결제 키 -> 그 키를 쓰도록 등록된 서버들
REGISTERED_TOOLS = {}                     # AI 도구 이름 -> {"hash": 등록 당시 해시, "kind": read|send|other}
CASES = {}                                # 상담 접수 번호 -> 고객. 비어 있으면 번호의 진위는 확인하지 않음
CANARY_KEYS = set()                       # 저장소에 심어 둔 미끼 키
COLLECTORS = set()                        # 여러 고객의 돈이 모이는 것이 정상인 수취처(공과금 등)
DIRECTORY_SERVERS = {"AD-DC"}             # 도메인 컨트롤러
PRIVILEGED_GROUPS = {"VIRT-ADMINS", "DOMAIN-ADMINS"}   # 변경에 두 사람의 승인이 필요한 그룹
SECURITY_ROLES = {"보안"}

# 정해진 간격으로 와야 하는 기록. 끊기면 상주형이 경보를 남긴다: (행위, 서버, 최대 간격(시간))
EXPECTED = []
HEARTBEAT_LIMIT = timedelta(minutes=5)    # 보안 제품의 생존 신호(heartbeat)가 끊긴 것으로 보는 시간

# 행위 목록. 여기에도 포탑 등록 목록(turrets/registry.json)에도 없는 행위는 보류한다.
#   needs_rows : 건수가 반드시 있어야 함
#   approval   : 해당 행위가 명시된 작업 승인이 반드시 필요함
#   export     : 자료를 밖으로 내보내는 행위
#   money      : 돈이 움직이는 행위. 담당 포탑이 응답하지 못하면 보류한다
ACTIONS = {
    "login": {}, "login_failed": {}, "logout": {}, "step_up_auth": {},
    "list_privileges": {}, "remote_access": {},
    "query": {"needs_rows": True},
    "export": {"needs_rows": True, "export": True},
    "usb_copy": {"export": True}, "mail_send": {"export": True},
    "print": {"export": True}, "netlink_send": {"export": True},
    "screen_capture": {}, "archive": {}, "file_copy": {}, "file_read": {}, "file_write": {},
    "create_account": {"approval": True}, "grant_privilege": {"approval": True},
    "register_device": {"approval": True},
    "disable_agent": {"approval": True}, "delete_log": {"approval": True},
    "change_rule": {"approval": True}, "add_exception": {"approval": True},
    "delete_backup": {"approval": True},
    "deploy_file": {"approval": True}, "web_file_create": {"approval": True},
    "label_feedback": {"approval": True}, "model_query": {},
    "transfer": {"money": True}, "batch_transfer": {"approval": True, "money": True},
    "approve_transfer": {"money": True}, "register_transfer": {}, "cancel_transfer": {},
    "card_authorize": {"money": True}, "change_payee": {}, "activate_account": {},
    "update_record": {"approval": True}, "delete_record": {"approval": True},
    "printer_stop": {"approval": True},
    "password_reset": {}, "mfa_reset": {}, "ticket_request": {}, "directory_replicate": {},
    "device_attach": {}, "usb_attach": {}, "process_start": {}, "net_connect": {},
    "run_command": {}, "log_export": {}, "shadow_copy": {"approval": True}, "backup_run": {},
    "change_firewall": {"approval": True}, "vm_power_off": {"approval": True},
    "package_install": {}, "package_publish": {}, "repo_clone": {}, "secret_search": {},
    "change_backup_policy": {"approval": True}, "delete_backup_job": {"approval": True},
    "delete_job": {"approval": True}, "library_load": {"approval": True},
    "driver_load": {"approval": True}, "boot_config": {"approval": True}, "service_stop": {},
    "tool_call": {}, "heartbeat": {},
    "cash_dispense": {"money": True}, "cert_issue": {"approval": True},
    "vm_snapshot": {"approval": True}, "vm_snapshot_remove": {"approval": True},
}

# 자료의 내용(contains, output_contains)이 밖으로 나가면 안 되는 종류인지
SENSITIVE_CONTENT = re.compile(r"credential|passw|secret|token|api.?key|private.?key|card|customer|personal|pii"
                               r"|account|payroll|고객|카드|계정|계좌|비밀|개인|인증|주민|급여", re.I)

# 추가 인증
AUTH_VALID = timedelta(minutes=10)
AUTH_FAIL_WINDOW = timedelta(minutes=10)
AUTH_FAIL_LIMIT = 5
AUTH_FAIL_DAILY_LIMIT = 10                # 천천히 반복하는 인증 요청 공격

# 이벤트에 적힌 시각과 실제로 받은 시각의 허용 오차
CLOCK_TOLERANCE = timedelta(minutes=5)

# 작업 승인 시스템의 내용을 모의한 데이터. 이벤트에 적힌 주장은 믿지 않고
# 계정/단말/서버/행위/시간을 직접 대조한다. requester와 approver가 같으면 무효다.
_DB_WORK = {"login", "remote_access", "query"}
APPROVALS = [
    {"ticket": "CHG-1001", "account": "admin01", "device": "PC-ADMIN-01",
     "target": "CUSTOMER-DB", "actions": _DB_WORK,
     "start": "2026-12-22T13:00:00", "end": "2026-12-22T17:00:00", "max_rows": 3_000},
    {"ticket": "CHG-1002", "account": "admin01", "device": "PC-ADMIN-01",
     "target": "CUSTOMER-DB", "actions": _DB_WORK,
     "start": "2026-12-23T22:00:00", "end": "2026-12-23T23:59:59", "max_rows": 1_000},
    {"ticket": "CHG-1003", "account": "admin01", "device": "PC-ADMIN-01",
     "target": "CUSTOMER-DB", "actions": _DB_WORK | {"export"},
     "start": "2026-12-24T10:00:00", "end": "2026-12-24T12:00:00",
     "max_rows": 1_000, "max_export_rows": 500},
    {"ticket": "CHG-1004", "account": "admin01", "device": "PC-ADMIN-01",
     "target": "ADMIN-PORTAL", "actions": {"register_device"},
     "start": "2026-12-24T14:00:00", "end": "2026-12-24T15:00:00", "max_rows": 1_000},
]

TEXT_FIELDS = ("timestamp", "session_id", "account", "device", "action", "target", "detail")
MAX_TEXT = 500


def _clean(value):
    """제어 문자를 없앤다. 줄바꿈으로 방어 로그에 가짜 줄을 끼워 넣지 못하게 한다."""
    return "".join(c if c.isprintable() else "?" for c in value[:MAX_TEXT])


def _clean_extra(key, value):
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return _clean(value)
    # 목록은 정해진 필드에만 허용한다. 다른 필드에 넣어 포탑을 고장 내지 못하게 한다.
    if key == "record_ids" and isinstance(value, list) and len(value) <= 1_000 and all(isinstance(v, str) for v in value):
        return [_clean(v) for v in value]
    raise ValueError(f"{key} 값의 형식이 잘못됨")


def plain_path(value):
    """경로 비교용 표준형. 구분자를 바꾸거나 '..'을 끼워 넣어도 같은 경로로 본다."""
    parts = []
    for part in unicodedata.normalize("NFKC", str(value)).replace("\\", "/").split("/"):
        if part == "..":
            parts[1:] = parts[1:-1]
        elif part != "." and (part or not parts):
            parts.append(part)
    return "/".join(parts)


def _time(value):
    when = datetime.fromisoformat(value)
    if when.tzinfo is not None:
        raise ValueError("시각에 시간대를 넣지 않아야 함")
    return when


def normalize(event):
    """검사와 표준화를 마친 새 dict를 반환. 형식이 잘못되면 ValueError."""
    if not isinstance(event, dict):
        raise ValueError("이벤트가 객체 형식이 아님")
    ev = {_clean(str(k)): _clean_extra(k, v) for k, v in event.items() if k not in TEXT_FIELDS}
    for key in TEXT_FIELDS:
        value = event.get(key)
        if not isinstance(value, str) or (not value.strip() and key != "detail"):
            raise ValueError(f"{key} 값이 없거나 문자열이 아님")
        ev[key] = _clean(value)
    ev["target"] = unicodedata.normalize("NFKC", ev["target"]).strip().upper()
    ev["action"] = unicodedata.normalize("NFKC", ev["action"]).strip().lower()
    ev["when"] = ev["claimed"] = _time(ev["timestamp"])
    for key in ("rows", "bytes", "amount", "seq", "count"):
        value = ev.setdefault(key, None)
        if value is not None and (type(value) is not int or value < 0):
            raise ValueError(f"{key}는 0 이상의 정수여야 함")
    if ev.get("payee_since") is not None:
        date.fromisoformat(str(ev["payee_since"]))   # 잘못된 날짜로 거래 감시를 피하지 못하게 한다
    ev["auth_ok"] = event.get("auth_ok") is True
    return ev


def jsonable(ev):
    """포탑에 넘길 JSON 형태. 시각은 문자열로 바꾼다."""
    return {k: v.isoformat() if isinstance(v, datetime) else
            sorted(v) if isinstance(v, (set, frozenset)) else v for k, v in ev.items()}


def fingerprint(event):
    return json.dumps(event, sort_keys=True, ensure_ascii=True, default=str)


def profile(account):
    return BASELINE[account]


def is_registered(ev):
    return ev["device"] in BASELINE[ev["account"]]["devices"]


def is_critical(ev):
    return ASSETS.get(ev["target"], "critical") == "critical"


def is_export(ev):
    return ACTIONS.get(ev["action"], {}).get("export", False)


def is_sensitive(ev, known=True):
    """추가 인증이나 승인으로 보호할 요청인지. known: 등록된 행위인지"""
    if ev["action"] in ("logout", "step_up_auth", "login_failed", "heartbeat"):
        return False
    return (ASSETS.get(ev["target"], "critical") in ("critical", "core") or not known or is_export(ev)
            or ACTIONS.get(ev["action"], {}).get("approval", False))


def is_off_hours(account, when):
    base = BASELINE[account]
    start, end = base["work_hours"]
    if (start, end) == (0, 24):
        return False
    weekend = when.weekday() >= 5 or when.date().isoformat() in HOLIDAYS
    return (weekend and base.get("type", "human") == "human") or not start <= when.hour < end


def sensitive_content(ev, *fields):
    """기록에 적힌 자료의 내용이 민감한지. 적혀 있지 않으면 False"""
    return any(isinstance(ev.get(f), str) and SENSITIVE_CONTENT.search(ev[f])
               for f in fields or ("contains", "output_contains"))


def verified(ev):
    """요청한 사람이 아닌 다른 경로나 다른 사람이 내용을 확인했는지"""
    other = ev.get("verified_by")
    return ("verified" in (ev.get("callback"), ev.get("second_channel"))
            or bool(other) and other != ev["account"])


def active_approvals(account, device, when):
    """지금 유효한 승인. 스스로 승인한 것은 무효다."""
    return [a for a in APPROVALS
            if a["account"] == account and a["device"] == device
            and datetime.fromisoformat(a["start"]) <= when <= datetime.fromisoformat(a["end"])
            and not (a.get("requester") and a["requester"] == a.get("approver"))]


def find_approval(ev, when=None):
    """계정, 단말, 서버, 행위, 시각(과 지정된 테이블)에 모두 맞는 승인을 찾는다."""
    # 화면 캡처는 조회가 승인된 화면이면 허용하되 횟수는 포탑이 따로 센다.
    action = "query" if ev["action"] == "screen_capture" else ev["action"]
    for a in active_approvals(ev["account"], ev["device"], when or ev["when"]):
        if (a["target"] == ev["target"] and action in a["actions"]
                and not ("tables" in a and ev.get("table") and ev["table"] not in a["tables"])):
            return a
    return None
