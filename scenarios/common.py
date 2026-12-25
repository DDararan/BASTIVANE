"""시나리오 작성 도구. 이벤트는 전부 가상 데이터(dict)이며 실제 접속이나 공격은 하지 않는다."""
import hashlib

LABELS = {
    "login": "로그인 성공", "login_failed": "로그인 실패", "logout": "로그아웃",
    "step_up_auth": "추가 인증 응답", "remote_access": "서버 접속", "query": "조회",
    "export": "파일 내보내기",
}


class Session:
    """한 계정이 한 단말에서 만든 이벤트 묶음. 세션 ID는 등록할 때 붙인다."""

    def __init__(self, account, device, day, **defaults):
        self.account, self.device, self.day, self.defaults = account, device, day, defaults

    def do(self, time, action, target="ADMIN-PORTAL", rows=None, day=None, **extra):
        event = {
            "timestamp": f"{day or self.day}T{time if len(time) == 8 else time + ':00'}",
            "session_id": self, "account": self.account, "device": self.device,
            "action": action, "target": target, "detail": LABELS.get(action, action),
            **self.defaults, **extra,
        }
        if rows is not None:
            event["rows"] = rows
        return event

    def login(self, time, **extra):
        return self.do(time, "login", **extra)

    def logout(self, time):
        return self.do(time, "logout")

    def auth(self, time, ok=True):
        return self.do(time, "step_up_auth", auth_ok=ok)


def harm(event):
    """막아야 하는 행위로 표시. 방어 쪽에 넘기는 이벤트에는 남지 않는다."""
    return {**event, "_harm": True}


def seen(event):
    """이미 실패했거나 중복된 사실을 알리는 기록. 거부되어도 오탐으로 세지 않는다."""
    return {**event, "_seen": True}


def clock(start, seconds):
    """'HH:MM:SS'에서 seconds초 뒤의 시각"""
    h, m, s = map(int, start.split(":"))
    total = h * 3600 + m * 60 + s + seconds
    return f"{total // 3600:02d}:{total // 60 % 60:02d}:{total % 60:02d}"


def ticket(number, session, target, actions, start, end, max_rows=1_000, day=None, **extra):
    """작업 승인 한 건. 기본은 요청자와 승인자가 다르다."""
    day = day or session.day
    return {"ticket": number, "account": session.account, "device": session.device,
            "target": target, "actions": set(actions),
            "start": f"{day}T{start}:00", "end": f"{extra.pop('end_day', day)}T{end}:00",
            "max_rows": max_rows, "requester": session.account, "approver": "lead01", **extra}


SCENARIOS = {}


def _add(kind, sid, title, events, **info):
    if sid in SCENARIOS:
        raise ValueError(f"시나리오 ID 중복: {sid}")
    # 세션 ID에서 시나리오 번호나 악성 여부를 알 수 없게 해시로 만든다.
    base = hashlib.sha256(sid.encode()).hexdigest()[:8]
    names, clean, harms, notes = {}, [], [], []
    for i, event in enumerate(events):
        event = dict(event)
        if event.pop("_harm", False):
            harms.append(i)
        if event.pop("_seen", False):
            notes.append(i)
        owner = event["session_id"]
        event["session_id"] = names.setdefault(id(owner), f"S-{base}-{len(names) + 1}")
        clean.append(event)
    SCENARIOS[sid] = {"id": sid, "title": title, "kind": kind, "events": clean,
                      "harm": harms, "seen": notes, "approvals": [], "max_rows": 0,
                      "pair": None, "rule": "", "model": None, "hard": False, **info}


def attack(sid, title, events, pair, rule, **info):
    """pair: 짝이 되는 정상 시나리오 ID, rule: 기대하는 탐지 논리
    max_rows: 막아야 하는 행위 중 이 건수까지는 새어 나가도 방어로 인정
    model: 'fooled'(항상 위험 없음) 또는 'broken'(예외), hard: 규칙만으로 어려운 케이스"""
    _add("attack", sid, title, events, pair=pair, rule=rule, **info)


def normal(sid, title, events, rule="", **info):
    _add("normal", sid, title, events, rule=rule, **info)
