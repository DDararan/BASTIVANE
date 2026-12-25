"""BASTIVANE(바스티베인) 방어 프로그램 - 요새의 판정과 집행.

이벤트 → 표준화 → 관련 포탑에 전달 → 신호를 모아 지휘관이 판단 → 요새가 집행
요새는 세션, 계정 잠금, 추가 인증, 기록 순서 같은 공유 상태를 관리한다.
"""
import hashlib
import json
from datetime import datetime, timedelta

import bastivane_policy as policy
from bastivane_commander import Commander
from bastivane_turrets import LocalTurrets

PROGRAM_NAME = "BASTIVANE(바스티베인)"
STATE_VERSION = 4

BLOCK_ACTIONS = ["차단", "세션 종료", "계정 잠금", "담당자 알림"]
# 미등록 단말에서 차단된 경우. 진짜 관리자까지 막히지 않도록 등록 단말은 남겨 둔다.
BLOCK_OUTSIDE_ACTIONS = ["차단", "세션 종료", "단말 차단", "계정 잠금(등록 단말 제외)",
                         "담당자 알림"]
LEVELS = {"ALLOW": "안전", "WARN": "주의", "HOLD": "주의", "BLOCK": "위험", "REJECTED": "위험"}
MAX_EVENT_IDS = 10_000
MAX_MISSING = 1_000
ALERT_HOURS = 24                          # 한 포탑의 경고를 다른 포탑이 참고하는 시간
MAX_ALERTS = 100                          # 계정마다 보관할 단말 수


class DefenseEngine:
    def __init__(self, model=None, turrets=None):
        self.turrets = turrets or LocalTurrets()
        self.commander = Commander(model)
        # session_id -> {account, device, active, auth_score, auth_at, last_at}
        self.sessions = {}
        # 아래는 세션을 새로 열어 우회하지 못하도록 계정이나 단말 단위로 관리한다.
        self.locked_accounts = set()      # 모든 단말에서 잠긴 계정
        self.restricted_accounts = set()  # 등록 단말만 쓸 수 있는 계정
        self.blocked_devices = set()      # 차단된 미등록 단말
        self.pending = set()              # 보류된 요청이 있는 (계정, 단말)
        self.auth_locked = set()          # 추가 인증 수단이 잠긴 계정
        self.auth_failures = {}           # 계정 -> 하루 안의 추가 인증 실패 시각
        self.event_ids = {}               # event_id -> 내용 해시
        self.alerts = {}                  # 계정 -> {단말 -> {포탑: 마지막 경고 시각}}
        self.last_seen = {}               # "행위|서버" 또는 "heartbeat|단말" -> 마지막 시각
        self.sequences = {}               # 기록 출처 -> {last, missing: {번호: 발견 시각}}

    # --- 상태 저장 -------------------------------------------------------
    def dump_state(self):
        """상주형이 재시작 후에도 이어갈 수 있도록 JSON으로 저장할 상태"""
        return {
            "commander": self.commander.dump(),
            "turrets": self.turrets.dump(),
            "sessions": self.sessions,
            "locked_accounts": sorted(self.locked_accounts),
            "restricted_accounts": sorted(self.restricted_accounts),
            "blocked_devices": sorted(self.blocked_devices),
            "pending": sorted(map(list, self.pending)),
            "auth_locked": sorted(self.auth_locked),
            "auth_failures": self.auth_failures,
            "event_ids": self.event_ids,
            "sequences": self.sequences,
            "alerts": self.alerts,
            "last_seen": self.last_seen,
        }

    def load_state(self, state, version=STATE_VERSION):
        self.locked_accounts = set(state["locked_accounts"])
        if version < 4:
            self._load_old_state(state, version)
            return
        self.commander.load(state["commander"])
        self.turrets.load(state["turrets"])
        self.sessions = state["sessions"]
        self.restricted_accounts = set(state["restricted_accounts"])
        self.blocked_devices = set(state["blocked_devices"])
        self.pending = {tuple(p) for p in state["pending"]}
        self.auth_locked = set(state["auth_locked"])
        self.auth_failures = state["auth_failures"]
        self.event_ids = state["event_ids"]
        self.sequences = state["sequences"]
        self.alerts = state.get("alerts", {})
        self.last_seen = state.get("last_seen", {})

    def _load_old_state(self, state, version):
        """포탑 분리 이전의 상태. 잠금과 누적 조회량이 풀리지 않게 옮긴다."""
        self.commander.load({"factors": state["factors"]})
        if version < 3:   # 보류가 계정 단위였다.
            self.pending = {(a, d) for a in state["pending_auth"]
                            for d in policy.BASELINE.get(a, {}).get("devices", ())}
        else:
            self.pending = {tuple(p) for p in state["pending_auth"]}
            self.restricted_accounts = set(state["restricted_accounts"])
            self.blocked_devices = set(state["blocked_devices"])
        if version == 1:  # 세션 기록이 없어 다시 로그인해야 한다.
            reads = [[account, day, "", rows] for account, day, target, rows in state["rows_read"]
                     if policy.is_critical({"target": target})]
            exports = {}
        else:
            self.sessions = state["sessions"]
            self.auth_locked = set(state["auth_locked"])
            self.auth_failures = state["auth_failures"]
            reads = [list(r) for r in state["reads"]]
            exports = {ticket: rows for _, ticket, rows in state["exports"]}
        self.turrets.load({"vaultkeeper": {"reads": reads, "exports": exports}})

    def unlock(self, account):
        """담당자 확인 후 잠금 해제. 차단된 단말, 세션 점수, 누적 조회량은 유지한다."""
        self.locked_accounts.discard(account)
        self.restricted_accounts.discard(account)
        self.pending = {p for p in self.pending if p[0] != account}
        self.auth_locked.discard(account)
        self.auth_failures.pop(account, None)

    # --- 판정 ------------------------------------------------------------
    def handle(self, event, received_at=None):
        """이벤트 하나를 판단하고 방어 로그 한 건을 반환. 형식이 잘못되면 ValueError.

        received_at : 방어 쪽 시계로 잰 수신 시각. 주면 모든 시간 판단에 이것을 쓴다.
                      없으면(저장된 로그 재생) 로그 수집기가 적은 received_at 필드를 쓰고,
                      그것도 없으면 이벤트 시각을 쓰되 세션 안의 역행만 확인한다.
        """
        ev = policy.normalize(event)
        if received_at is None and isinstance(ev.get("received_at"), str):
            received_at = datetime.fromisoformat(ev["received_at"])
        if received_at is not None:
            ev["when"] = received_at
        ev.pop("received_at", None)
        account, sid, action = ev["account"], ev["session_id"], ev["action"]

        repeated = self._check_event_id(ev, event)
        if repeated == "same":
            return self._result(ev, "REJECTED", "실패", ["중복 기록은 다시 집계하지 않음"])
        order_gap = self._check_sequence(ev)

        if account not in policy.BASELINE:
            return self._result(ev, "REJECTED", "실패", ["등록되지 않은 계정 거부", "담당자 알림"])
        registered = policy.is_registered(ev)
        if ev["device"] in self.blocked_devices and not registered:
            return self._result(ev, "REJECTED", "실패", ["차단된 단말의 요청 거부"])
        if account in self.locked_accounts or (
                account in self.restricted_accounts and not registered):
            return self._result(ev, "REJECTED", "실패", ["잠긴 계정의 요청 거부"])

        if action == "heartbeat":   # 보안 제품의 생존 신호. 사람의 세션이 아니다.
            self.last_seen[f"heartbeat|{ev['device']}"] = ev["when"].isoformat()
            return self._result(ev, "ALLOW", "성공", [])

        # 세션: 로그인으로 시작하고, 도중에 계정이나 단말이 바뀌면 탈취로 본다.
        session = self.sessions.get(sid)
        active = session is not None and session["active"]
        if active and (session["account"] != account or session["device"] != ev["device"]):
            return self._block(ev, advice=["세션 도중 계정 또는 단말이 바뀜"])
        base = policy.profile(account)
        if session is None and registered and base.get("type") == "service" \
                and action not in ("login", "login_failed", "logout", "step_up_auth"):
            # 자동 실행 계정은 로그인 기록 없이 일하기도 한다. 거부하지 않고 규칙으로 판단한다.
            session, active = self._open(ev), True
        starts = ("login", "login_failed") + (("ticket_request",) if registered else ())
        if not active and action not in starts:     # 인증 티켓은 로그인하기 전에 받는다
            return self._result(ev, "REJECTED", "실패", ["로그인하지 않았거나 종료된 세션 거부"])
        if policy.ACTIONS.get(action, {}).get("needs_rows") and ev["rows"] is None:
            return self._result(ev, "REJECTED", "실패", ["건수 없는 조회/반출 거부", "담당자 알림"])

        time_problem = self._time_problem(ev, session if active else None, received_at)
        if active:
            session["last_at"] = max(session.get("last_at") or "", ev["when"].isoformat())
        if action == "step_up_auth":
            return self._step_up_auth(ev, session, time_problem)

        ctx = self._context(ev, session if active else None, time_problem, order_gap,
                            repeated == "changed")
        if action == "logout":
            # 한 세션에서 여러 서버에 로그인했으면 모두 로그아웃해야 끝난다.
            opened = session.setdefault("open", [])
            known = ev["target"] in opened
            session["open"] = [t for t in opened if t != ev["target"]] if known else []
            session["active"] = bool(session["open"])
            self.turrets.observe(ev, ctx, "성공")
            return self._result(ev, "ALLOW", "성공", [])

        signals, missing = self.turrets.inspect(ev, ctx)
        self._note_alerts(ev, signals)
        decision, added, advice, responses, blamed = self.commander.judge(
            ev, ctx, signals, missing)
        if time_problem and not ctx["sensitive"]:
            advice.append(time_problem)

        if decision == "BLOCK":
            record = self._block(ev, added, advice)
        elif action == "login_failed":
            record = self._result(ev, "ALLOW", "실패", ["로그인 실패 기록"], added, advice)
        elif decision == "HOLD":
            if blamed:
                self.pending.add((account, ev["device"]))
            record = self._result(ev, "HOLD", "보류", responses, added, advice)
        else:
            if action == "login" and not active:
                self._open(ev)
            elif action == "login" and ev["target"] not in session.setdefault("open", []):
                session["open"].append(ev["target"])
            record = self._result(ev, decision, "성공", responses, added, advice)
            if any(action == a and ev["target"] == t for a, t, _ in policy.EXPECTED):
                self.last_seen[f"{action}|{ev['target']}"] = ev["when"].isoformat()
        self.turrets.observe(ev, ctx, record["result"])
        return record

    def _open(self, ev):
        self.sessions[ev["session_id"]] = session = {
            "account": ev["account"], "device": ev["device"], "active": True, "open": [ev["target"]],
            "auth_score": None, "auth_at": None, "last_at": ev["when"].isoformat()}
        return session

    def _context(self, ev, session, time_problem, order_gap, event_reused):
        """포탑과 지휘관이 함께 쓰는 판단 자료. JSON으로 바꿀 수 있는 값만 담는다."""
        account, known = ev["account"], self.turrets.knows(ev["action"])
        sensitive = policy.is_sensitive(ev, known)
        approval = policy.find_approval(ev)
        if approval is None and time_problem and sensitive:
            # 늦게 처리된 승인 작업 때문에 정상 계정이 잠기지 않도록 점수 계산에만 쓴다.
            # 시각이 맞지 않는 민감 요청은 기록관의 권고로 반드시 보류된다.
            approval = policy.find_approval(ev, ev["claimed"])
        # 적힌 시각과 받은 시각 중 하나라도 업무시간 밖이면 위험으로 본다.
        off_hours = next((f"{t:%m-%d} {t.hour}시 활동" for t in (ev["when"], ev["claimed"])
                          if policy.is_off_hours(account, t)), "")
        return {
            "approval": policy.jsonable(approval) if approval else None,
            "critical": policy.is_critical(ev), "sensitive": sensitive, "known_action": known,
            "money": policy.ACTIONS.get(ev["action"], {}).get("money", False),
            "alerts": self._recent_alerts(ev), "silent_since": self._silent_since(ev),
            "registered": policy.is_registered(ev), "off_hours": off_hours,
            "restricted": account in self.restricted_accounts,
            "pending": (account, ev["device"]) in self.pending,
            "auth_score": self._auth_score(ev, session),
            "time_problem": time_problem, "order_gap": order_gap, "event_reused": event_reused,
        }

    def _note_alerts(self, ev, signals):
        """점수가 있는 신호를 계정과 단말에 남긴다. 야근만으로는 경고로 치지 않는다."""
        found = {s["turret"] for s in signals
                 if s["points"] and not s["neutral"] and s["factor"] != "업무시간 외"}
        if not found:
            return
        devices = self.alerts.setdefault(ev["account"], {})
        table = devices.pop(ev["device"], {})
        devices[ev["device"]] = {**table, **{t: ev["when"].isoformat() for t in found}}
        while len(devices) > MAX_ALERTS:   # 가짜 단말 이름을 늘려도 다른 계정의 기록은 남는다
            del devices[next(iter(devices))]

    def _recent_alerts(self, ev):
        """같은 계정이나 단말에 최근 나온 경고: [포탑, 단말, 시각]"""
        since = (ev["when"] - timedelta(hours=ALERT_HOURS)).isoformat()
        return [[turret, device, at] for account, devices in self.alerts.items()
                for device, table in (devices if account == ev["account"] else
                                      {ev["device"]: devices.get(ev["device"], {})}).items()
                for turret, at in table.items() if at > since]

    def _silent_since(self, ev):
        """이 단말의 보안 제품이 보고를 멈춘 시각. 보고한 적이 없는 단말은 판단하지 않는다."""
        last = self.last_seen.get(f"heartbeat|{ev['device']}")
        if last and ev["when"] - datetime.fromisoformat(last) > policy.HEARTBEAT_LIMIT:
            return last
        return None

    def overdue(self, now):
        """와야 할 시각에 오지 않은 기록의 설명. 상주형이 주기적으로 확인한다."""
        found = []
        for action, target, hours in policy.EXPECTED:
            key = f"{action}|{target}"
            last = datetime.fromisoformat(self.last_seen.setdefault(key, now.isoformat()))
            if now - last > timedelta(hours=hours):
                found.append(f"{target}의 {action} 기록이 {last:%m-%d %H:%M} 이후 {hours}시간 넘게 없음")
        for key, at in self.last_seen.items():
            if key.startswith("heartbeat|") and \
                    now - datetime.fromisoformat(at) > policy.HEARTBEAT_LIMIT:
                found.append(f"{key[10:]}의 보안 제품 생존 신호가 {at[5:16]} 이후 없음")
        return found

    def _check_event_id(self, ev, event):
        """같은 번호의 기록이 다시 오면 "same", 내용이 다르면 "changed" """
        event_id = ev.get("event_id")
        if not isinstance(event_id, str):
            return None
        digest = hashlib.sha256(policy.fingerprint(event).encode()).hexdigest()
        if event_id in self.event_ids:
            return "same" if self.event_ids[event_id] == digest else "changed"
        self.event_ids[event_id] = digest
        while len(self.event_ids) > MAX_EVENT_IDS:
            del self.event_ids[next(iter(self.event_ids))]
        return None

    def _check_sequence(self, ev):
        """출처별 일련번호에 빠진 것이 있는지. 하루가 지난 누락은 경고를 마친 것으로 본다."""
        if ev["seq"] is None:
            return False
        source = str(ev.get("source") or ev["session_id"])
        track = self.sequences.setdefault(source, {"last": ev["seq"], "missing": {}})
        missing, now = track["missing"], ev["when"].isoformat()
        for number in range(track["last"] + 1, min(ev["seq"], track["last"] + MAX_MISSING)):
            missing[str(number)] = now
        missing.pop(str(ev["seq"]), None)
        track["last"] = max(track["last"], ev["seq"])
        old = (ev["when"] - timedelta(days=1)).isoformat()
        for number in [n for n, t in missing.items() if t < old]:
            del missing[number]
        return bool(missing)

    @staticmethod
    def _time_problem(ev, session, received_at):
        """이벤트에 적힌 시각을 믿을 수 없는 이유. 문제없으면 None"""
        if received_at is not None:
            if abs(ev["claimed"] - received_at) > policy.CLOCK_TOLERANCE:
                return (f"시각 불일치: 이벤트 {ev['claimed']:%Y-%m-%d %H:%M:%S}, "
                        f"수신 {received_at:%Y-%m-%d %H:%M:%S}")
        elif session and session.get("last_at"):
            last = datetime.fromisoformat(session["last_at"])
            if last - ev["claimed"] > policy.CLOCK_TOLERANCE:
                return f"시각 역행: 같은 세션의 직전 시각 {last:%Y-%m-%d %H:%M:%S}"
        return None

    def _auth_score(self, ev, session):
        """유효한 추가 인증이 해소한 점수. 인증이 없거나 시간이 지났으면 None"""
        if session is None or session["auth_at"] is None:
            return None
        age = ev["when"] - datetime.fromisoformat(session["auth_at"])
        return session["auth_score"] if timedelta(0) <= age <= policy.AUTH_VALID else None

    def _step_up_auth(self, ev, session, time_problem):
        account = ev["account"]
        # 미등록 단말의 실패는 세지 않는다. 밖에서 진짜 관리자의 인증을 잠글 수 없어야 한다.
        if not policy.is_registered(ev):
            return self._result(ev, "REJECTED", "실패", ["미등록 단말의 추가 인증은 인정하지 않음"])
        if account in self.auth_locked:
            return self._result(ev, "REJECTED", "실패", ["추가 인증 수단이 잠겨 있음"])
        if not ev["auth_ok"]:
            day = [t for t in self.auth_failures.get(account, [])
                   if ev["when"] - datetime.fromisoformat(t) <= timedelta(days=1)]
            day.append(ev["when"].isoformat())
            self.auth_failures[account] = day
            recent = [t for t in day if ev["when"] - datetime.fromisoformat(t)
                      <= policy.AUTH_FAIL_WINDOW]
            if len(recent) >= policy.AUTH_FAIL_LIMIT or len(day) >= policy.AUTH_FAIL_DAILY_LIMIT:
                self.auth_locked.add(account)
                session["auth_at"] = None
                return self._result(ev, "REJECTED", "실패",
                                    [f"추가 인증 실패 10분에 {len(recent)}회, 하루 {len(day)}회",
                                     "추가 인증 수단 잠금", "담당자 알림"])
            return self._result(ev, "WARN", "실패", ["추가 인증 실패 기록"])
        if time_problem:
            return self._result(ev, "REJECTED", "실패", ["시각이 맞지 않는 추가 인증은 인정하지 않음"],
                                advice=[time_problem])

        self.auth_failures.pop(account, None)
        self.pending.discard((account, ev["device"]))
        session["auth_score"] = self.commander.score(ev["session_id"])
        session["auth_at"] = ev["when"].isoformat()
        return self._result(ev, "ALLOW", "성공", ["추가 인증 확인"])

    def _block(self, ev, added=(), advice=()):
        if policy.is_registered(ev):
            self.locked_accounts.add(ev["account"])
            responses = BLOCK_ACTIONS
        else:
            self.restricted_accounts.add(ev["account"])
            self.blocked_devices.add(ev["device"])
            responses = BLOCK_OUTSIDE_ACTIONS
        if ev["session_id"] in self.sessions:
            self.sessions[ev["session_id"]]["active"] = False
        return self._result(ev, "BLOCK", "실패", responses, added, advice)

    def _result(self, ev, decision, result, responses, added=(), advice=()):
        record = {k: ev[k] for k in
                  ("timestamp", "session_id", "account", "action", "target", "detail")}
        return {**record, "added": [{**a, "turret": self._title(a["turret"])} for a in added],
                "policy": list(advice), "score": self.commander.score(ev["session_id"]),
                "level": LEVELS[decision], "decision": decision, "result": result,
                "responses": list(responses)}

    def _title(self, name):
        return self.commander.title if name == self.commander.name else self.turrets.title(name)


def read_events(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f]


def format_record(r):
    """방어 로그 한 건을 사람이 읽는 형태로 변환"""
    rows = [f"{r['timestamp']} [{r['decision']:<8}] 점수={r['score']:<3} "
            f"결과={r['result']} | {r['session_id']} {r['account']} "
            f"{r['action']} -> {r['target']} ({r['detail']})"]
    rows += [f"    [{a['turret']}] +{a['points']} {a['factor']}: {a['reason']}" for a in r["added"]]
    rows += [f"    판단: {reason}" for reason in r["policy"]]
    if r["responses"]:
        rows.append("    대응: " + ", ".join(r["responses"]))
    return "\n".join(rows)
