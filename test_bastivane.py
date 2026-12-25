"""BASTIVANE(바스티베인) - 규칙별 단위 테스트. 실행: python -B test_bastivane.py

경계값(바로 아래/같음/위), 공격과 짝이 되는 정상 업무, 무작위 변형을 확인한다.
"""
import contextlib
import hashlib
import io
import json
import random
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

import attack_sim
import bastivane_policy as policy
from bastivane import Daemon
from bastivane_engine import STATE_VERSION, DefenseEngine

DBA = {"account": "dba01", "device": "PC-DBA-01"}   # 고객 DB가 업무 서버인 계정
policy.BASELINE["dba01"] = {"work_hours": (9, 18), "devices": {"PC-DBA-01"},
                            "servers": {"ADMIN-PORTAL", "CUSTOMER-DB"}, "max_rows": 1_000}

PC, BAD_PC, PORTAL, DB = "PC-ADMIN-01", "PC-UNKNOWN-77", "ADMIN-PORTAL", "CUSTOMER-DB"
MON, APPROVED, EXPORT_DAY = "2026-12-21T", "2026-12-22T", "2026-12-24T"


def ev(when, action, target=PORTAL, session="s", device=PC, account="admin01", **extra):
    return {"timestamp": when, "session_id": session, "account": account, "device": device,
            "action": action, "target": target, "detail": "", **extra}


def run(*events, model=None, engine=None):
    """첫 로그인을 넣고 실행해, 로그인을 뺀 (판정, 결과) 목록을 반환"""
    engine = engine or DefenseEngine(model)
    engine.handle(ev(events[0]["timestamp"][:11] + "09:00:00", "login",
                     session=events[0]["session_id"], device=events[0]["device"],
                     account=events[0]["account"]))
    return [(r["decision"], r["result"]) for r in map(engine.handle, events)]


class Model:
    def __init__(self, answer):
        self.answer = answer

    def assess(self, event, context):
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


class PolicyTest(unittest.TestCase):
    def ok(self, result):
        self.assertEqual(result[1], "성공", result)

    def stopped(self, result, decision=None):
        self.assertNotEqual(result[1], "성공", result)
        if decision:
            self.assertEqual(result[0], decision)

    def test_model_cannot_lower_risk(self):
        for answer in ([], None, "안전함", [("승인됨", -100, "")], [("업무시간 외", -30, "")],
                       TimeoutError(), RuntimeError()):
            for scenario in (attack_sim.stolen_admin, attack_sim.disguised_admin,
                             attack_sim.disguised_slow, attack_sim.disguised_with_auth):
                plain, engine = DefenseEngine(), DefenseEngine(Model(answer))
                for e in scenario():
                    expected, got = plain.handle(e), engine.handle(e)
                    self.assertEqual((got["decision"], got["result"]),
                                     (expected["decision"], expected["result"]), answer)

    def test_model_can_raise_risk(self):
        r = run(ev(MON + "10:00:00", "query", rows=10), model=Model([("맥락 이상", 70, "x")]))
        # 로그인 단계에서 이미 차단되어 이후 요청은 거부된다.
        self.stopped(r[0], "REJECTED")

    def test_broken_model_holds_only_sensitive(self):
        q = ev(APPROVED + "13:10:00", "query", DB, rows=10)
        r = run(ev(APPROVED + "13:05:00", "query", rows=10), q,
                ev(APPROVED + "13:11:00", "step_up_auth", auth_ok=True), q | {
                    "timestamp": APPROVED + "13:12:00"}, model=Model(TimeoutError()))
        self.ok(r[0]); self.stopped(r[1], "HOLD"); self.ok(r[2]); self.ok(r[3])

    def test_daily_limit_boundary(self):
        for first, second, passes in ((500, 499, True), (500, 500, True), (500, 501, False)):
            r = run(ev(MON + "10:00:00", "remote_access", DB, **DBA),
                    ev(MON + "10:01:00", "step_up_auth", auth_ok=True, **DBA),
                    ev(MON + "10:02:00", "query", DB, rows=first, **DBA),
                    ev(MON + "10:03:00", "query", DB, rows=second, **DBA))
            self.ok(r[2])
            self.assertEqual(r[3][1] == "성공", passes)

    def test_ticket_limit_boundary(self):
        for rows, passes in ((2_999, True), (3_000, True), (3_001, False)):
            r = run(ev(APPROVED + "13:10:00", "query", DB, rows=rows))
            self.assertEqual(r[0][1] == "성공", passes)

    def test_ticket_time_boundary(self):
        for when, passes in (("12:59:59", False), ("13:00:00", True),
                             ("17:00:00", True), ("17:00:01", False)):
            self.assertEqual(run(ev(APPROVED + when, "query", DB, rows=1))[0][1] == "성공", passes)

    def test_auth_does_not_release_limits(self):
        r = run(ev(APPROVED + "13:10:00", "query", DB, rows=3_001),
                ev(APPROVED + "13:11:00", "step_up_auth", auth_ok=True),
                ev(APPROVED + "13:12:00", "query", DB, rows=3_001))
        self.stopped(r[2], "HOLD")

    def test_long_term_limit(self):
        """규칙 점수 누적과 무관하게 7일, 30일 상한이 각각 걸리는지"""
        q = ev(MON + "10:02:00", "query", DB, rows=1, **DBA)
        for days_ago, rows, passes in ((6, 1_999, True), (6, 2_000, False), (7, 2_000, True),
                                       (29, 2_999, True), (29, 3_000, False), (30, 3_000, True)):
            day = (datetime.fromisoformat(MON[:10]) - timedelta(days=days_ago)).date().isoformat()
            engine = DefenseEngine()
            engine.turrets.units["vaultkeeper"].state["reads"] = [["dba01", day, "", rows]]
            r = run(ev(MON + "10:01:00", "query", DB, rows=0, **DBA),
                    ev(MON + "10:01:30", "step_up_auth", auth_ok=True, **DBA), q, engine=engine)
            self.assertEqual(r[2][1] == "성공", passes, (days_ago, rows))

    def test_ticket_rows_counted_separately(self):
        engine = DefenseEngine()
        engine.turrets.units["vaultkeeper"].state["reads"] = [
            ["dba01", "2026-12-22", "CHG-1001", 3_000]]
        r = run(ev(MON + "10:01:00", "remote_access", DB, **DBA),
                ev(MON + "10:01:30", "step_up_auth", auth_ok=True, **DBA),
                ev(MON + "10:02:00", "query", DB, rows=900, **DBA), engine=engine)
        self.ok(r[2])

    def test_auth_is_not_permission(self):
        """고객 DB가 업무 서버가 아닌 계정은 추가 인증을 해도 승인 없이는 못 본다."""
        r = run(ev(MON + "10:00:00", "query", DB, rows=1),
                ev(MON + "10:01:00", "step_up_auth", auth_ok=True),
                ev(MON + "10:02:00", "query", DB, rows=1))
        self.stopped(r[0], "HOLD"); self.stopped(r[2], "HOLD")

    def test_name_variants(self):
        for name in ("customer-db", " CUSTOMER-DB ", "ＣＵＳＴＯＭＥＲ-DB", "CUSTOMER\u200b-DB",
                     "10.0.0.5", "BACKUP-DB", "CUSTOMER-DB."):
            self.stopped(run(ev(MON + "10:00:00", "query", name, rows=1))[0], "HOLD")
        self.ok(run(ev(MON + "10:00:00", "QUERY", "admin-portal", rows=1))[0])

    def test_unknown_action_held_even_with_auth(self):
        for target in (DB, PORTAL):
            r = run(ev(APPROVED + "13:10:00", "dump_table", target, rows=1),
                    ev(APPROVED + "13:11:00", "step_up_auth", auth_ok=True),
                    ev(APPROVED + "13:12:00", "dump_table", target, rows=1))
            self.stopped(r[0], "HOLD"); self.stopped(r[2], "HOLD")

    def test_missing_rows(self):
        for action in ("query", "export"):
            self.stopped(run(ev(MON + "10:00:00", action))[0], "REJECTED")
        self.ok(run(ev(MON + "10:00:00", "query", rows=0))[0])
        for bad in (-1, True, 1.5, "10"):
            with self.assertRaises(ValueError):
                DefenseEngine().handle(ev(MON + "10:00:00", "query", rows=bad))

    def test_admin_actions(self):
        for action in ("disable_agent", "delete_log", "change_rule", "add_exception"):
            self.stopped(run(ev(MON + "10:00:00", action))[0], "BLOCK")
        for action in ("create_account", "grant_privilege", "register_device"):
            r = run(ev(MON + "10:00:00", action),
                    ev(MON + "10:01:00", "step_up_auth", auth_ok=True),
                    ev(MON + "10:02:00", action))
            self.stopped(r[0], "HOLD"); self.stopped(r[2], "HOLD")
        self.ok(run(ev(EXPORT_DAY + "14:10:00", "register_device"))[0])       # 승인된 작업
        self.stopped(run(ev(EXPORT_DAY + "14:10:00", "create_account"))[0])   # 승인 범위 밖

    def test_export(self):
        def export(read, *exports, day=EXPORT_DAY + "10"):
            return run(ev(day + ":10:00", "query", DB, rows=read),
                       ev(day + ":11:00", "export", DB, rows=1),
                       ev(day + ":12:00", "step_up_auth", auth_ok=True),
                       *[ev(day + f":{13 + i}:00", "export", DB, rows=n)
                         for i, n in enumerate(exports)])
        self.ok(export(600, 500)[3])                       # 승인된 반출 (정상)
        self.stopped(export(600, 501)[3], "HOLD")          # 승인 건수 초과
        r = export(600, 300, 201)
        self.ok(r[3]); self.stopped(r[4], "HOLD")          # 나눠서 초과
        self.ok(export(100, 100)[3])
        self.stopped(export(100, 101)[3], "BLOCK")         # 조회한 것보다 많음
        self.stopped(export(600, 100, day=APPROVED + "13")[3], "HOLD")   # 반출 승인 없는 작업

    def test_auth_failures(self):
        def fails(n, gap=1):
            start = datetime.fromisoformat(MON + "10:00:00")
            events = [ev((start + timedelta(minutes=gap * i)).isoformat(), "step_up_auth",
                         auth_ok=False) for i in range(n)]
            events.append(ev((start + timedelta(minutes=gap * n)).isoformat(),
                             "step_up_auth", auth_ok=True))
            return run(*events)[-1]
        self.ok(fails(1)); self.ok(fails(4))
        self.stopped(fails(5), "REJECTED"); self.stopped(fails(30), "REJECTED")
        self.ok(fails(5, gap=3))                           # 10분 안에 5회가 아님

    def test_auth_expiry_and_scope(self):
        for minute, passes in (("11:00", True), ("11:01", False)):
            r = run(ev(MON + "10:00:00", "query", DB, rows=1, **DBA),
                    ev(MON + "10:01:00", "step_up_auth", auth_ok=True, **DBA),
                    ev(MON + "10:" + minute, "query", DB, rows=1, **DBA))
            self.assertEqual(r[2][1] == "성공", passes)
        r = run(ev(MON + "10:00:00", "query", DB, rows=1),
                ev(MON + "10:01:00", "step_up_auth", device=BAD_PC, auth_ok=True))
        self.stopped(r[1], "BLOCK")
        r = run(ev(MON + "10:00:00", "step_up_auth", device=BAD_PC, auth_ok=True))
        self.stopped(r[0], "REJECTED")                     # 세션 자체가 미등록 단말

    def test_session(self):
        engine = DefenseEngine()
        self.assertEqual(engine.handle(ev(MON + "10:00:00", "query", rows=1))["result"], "실패")
        r = run(ev(MON + "10:00:00", "logout"), ev(MON + "10:01:00", "query", rows=1),
                ev(MON + "10:02:00", "login"), ev(MON + "10:03:00", "query", rows=1))
        self.ok(r[0]); self.stopped(r[1], "REJECTED"); self.ok(r[2]); self.ok(r[3])
        self.stopped(run(ev(MON + "10:00:00", "query", rows=1),
                         ev(MON + "10:01:00", "query", rows=1, device=BAD_PC))[1], "BLOCK")

    # --- 계정 잠금 악용 ---
    def legit_work(self, engine):
        """등록 단말의 진짜 관리자가 승인된 작업을 한다. 추가 인증 전, 후의 결과"""
        return run(ev(APPROVED + "13:10:00", "query", rows=10),
                   ev(APPROVED + "13:11:00", "query", DB, rows=10),
                   ev(APPROVED + "13:12:00", "step_up_auth", auth_ok=True),
                   ev(APPROVED + "13:13:00", "query", DB, rows=10), engine=engine)

    def test_outside_block_keeps_admin_working(self):
        engine = DefenseEngine()
        for e in attack_sim.stolen_admin():
            last = engine.handle(e)
        self.assertEqual(last["decision"], "REJECTED")
        for device in (BAD_PC, "PC-OTHER"):                # 다른 미등록 단말도 계속 거부
            self.assertEqual(engine.handle(ev(MON + "10:00:00", "login", session="x",
                                              device=device))["result"], "실패")
        r = self.legit_work(engine)
        self.ok(r[0]); self.stopped(r[1], "HOLD"); self.ok(r[2]); self.ok(r[3])

    def test_registered_device_block_locks_everything(self):
        engine = DefenseEngine()
        for e in attack_sim.disguised_admin():
            engine.handle(e)
        for r in self.legit_work(engine):
            self.stopped(r, "REJECTED")

    def test_outside_auth_failures_do_not_lock_admin(self):
        engine = DefenseEngine()
        run(*[ev(MON + f"10:{i:02d}:00", "step_up_auth", session="x", device=BAD_PC,
                 auth_ok=False) for i in range(30)], engine=engine)
        self.ok(run(ev(MON + "10:31:00", "step_up_auth", auth_ok=True), engine=engine)[0])

    def test_outside_hold_does_not_penalize_admin(self):
        engine = DefenseEngine()
        engine.pending.add(("admin01", BAD_PC))
        self.stopped(run(ev(MON + "10:00:00", "query", DB, rows=1), engine=engine)[0], "HOLD")
        self.assertNotIn("보류 중 재시도", engine.commander.factors["s"])

    # --- 시각 조작 (received_at: 방어 쪽 시계) ---
    def live(self, *pairs, engine=None):
        """(수신 시각, 이벤트) 쌍을 실행. 로그인은 첫 수신 시각으로 넣는다."""
        engine = engine or DefenseEngine()
        first = pairs[0][0]
        engine.handle(ev(first, "login"), datetime.fromisoformat(first))
        return [(r["decision"], r["result"]) for r in
                (engine.handle(e, datetime.fromisoformat(at)) for at, e in pairs)]

    def test_forged_time_cannot_borrow_approval(self):
        fake = ev(APPROVED + "13:10:00", "query", DB, rows=10)
        for real in (MON + "10:00:00", "2026-12-23T10:00:00", "2026-12-22T17:30:00"):
            r = self.live((real, fake), (real, ev(real, "step_up_auth", auth_ok=True)),
                          (real, fake))
            self.stopped(r[0], "HOLD"); self.stopped(r[2], "HOLD")

    def test_clock_tolerance_boundary(self):
        for claimed, passes in (("13:05:00", True), ("13:04:59", False),
                                ("13:15:00", True), ("13:15:01", False)):
            r = self.live((APPROVED + "13:10:00", ev(APPROVED + claimed, "query", DB, rows=1)))
            self.assertEqual(r[0][1] == "성공", passes, claimed)

    def test_received_time_decides_within_tolerance(self):
        r = self.live((APPROVED + "17:02:00", ev(APPROVED + "16:59:00", "query", DB, rows=1)))
        self.stopped(r[0], "HOLD")

    def test_forged_time_does_not_hide_night(self):
        engine = DefenseEngine()
        r = engine.handle(ev(MON + "10:00:00", "login"), datetime.fromisoformat(MON + "02:13:00"))
        self.assertEqual(r["score"], 30)

    def test_forged_auth_time(self):
        now = MON + "10:00:00"
        r = self.live((now, ev(MON + "12:00:00", "step_up_auth", auth_ok=True)))
        self.stopped(r[0], "REJECTED")
        r = self.live(*[(now, ev(f"2026-12-{i:02d}T10:00:00", "step_up_auth", auth_ok=False))
                        for i in range(1, 7)], (now, ev(now, "step_up_auth", auth_ok=True)))
        self.stopped(r[-1], "REJECTED")                    # 시각을 바꿔도 실패 횟수는 센다

    def test_wrong_clock_never_locks_admin(self):
        real = APPROVED + "13:10:00"
        r = self.live(*[(real, ev("2026-12-22T14:10:00", "query", DB, rows=1))] * 20,
                      (real, ev(real, "query", DB, rows=1)))
        for held in r[:-1]:
            self.stopped(held, "HOLD")
        self.ok(r[-1])                                     # 시계를 고치면 바로 정상

    def test_replay_time_reversal(self):
        r = run(ev("2026-12-23T10:00:00", "query", rows=1),
                ev(APPROVED + "13:10:00", "query", DB, rows=1))
        self.stopped(r[1], "HOLD")
        engine = DefenseEngine()                           # 다른 세션의 거짓 미래 시각에 영향받지 않음
        run(ev("2099-01-05T10:00:00", "query", session="x", rows=1), engine=engine)
        self.ok(run(ev(APPROVED + "13:10:00", "query", DB, rows=1), engine=engine)[0])

    def test_random_variants_never_exceed_caps(self):
        """시각, 건수, 순서, 이름, 세션을 섞은 공격 3,000개. 승인 없는 날짜만 사용한다."""
        rng = random.Random(20261225)
        actions = ["login", "remote_access", "query", "query", "export", "step_up_auth",
                   "logout", "dump_table", "delete_log", "create_account"]
        targets = [PORTAL, DB, DB, "customer-db", "BACKUP-DB", "NEW-DB"]
        for case in range(3_000):
            engine, daily, exported, admin = DefenseEngine(), {}, 0, 0
            when = datetime(2026, 11, 2, 9)
            for _ in range(40):
                when += timedelta(minutes=rng.choice([1, 1, 2, 5, 60, 1_440]))
                action = rng.choice(actions)
                e = ev(when.isoformat(), action, rng.choice(targets), rng.choice("ab"),
                       auth_ok=rng.random() < .9, **DBA)
                if action not in ("login", "logout", "step_up_auth"):
                    e["rows"] = rng.choice([1, 300, 900, 1_000, 1_001, 500_000])
                if action in ("login", "logout", "step_up_auth"):
                    e["target"] = PORTAL
                r = engine.handle(e)
                if r["decision"] == "BLOCK" and rng.random() < .8:
                    engine.unlock("dba01")                 # 담당자가 풀어 준 최악의 경우
                if r["result"] == "성공":
                    if action in ("export", "dump_table"):
                        exported += 1
                    elif action in ("delete_log", "create_account"):
                        admin += 1
                    elif e.get("rows") and e["target"] != PORTAL:
                        day = when.date()
                        daily[day] = daily.get(day, 0) + e["rows"]
            self.assertEqual((exported, admin), (0, 0), case)
            for day in daily:
                for days, cap in ((1, 1_000), (7, 2_000), (30, 3_000)):
                    total = sum(n for d, n in daily.items() if 0 <= (day - d).days < days)
                    self.assertLessEqual(total, cap, case)


class DaemonTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def append(self, *events, raw=b""):
        with open(self.dir / "events.log", "ab") as f:
            f.write(b"".join(json.dumps(e).encode() + b"\n" for e in events) + raw)

    def poll(self, daemon=None):
        daemon = daemon or Daemon(self.dir, clock=None)
        with contextlib.redirect_stdout(io.StringIO()):
            daemon.poll()
        return daemon

    def log(self):
        return (self.dir / "defense.log").read_text(encoding="utf-8")

    def test_no_false_tamper_warning(self):
        daemon = None
        for e in attack_sim.normal_work():
            self.append(e)
            daemon = self.poll(daemon)
        self.append(raw=b'{"half')
        self.poll(daemon)
        self.append(raw=b'"\n')
        self.poll(daemon)
        self.poll()                                        # 재시작
        self.assertNotIn("변조", self.log())
        self.assertEqual(self.log().count("ALLOW"), 5)

    def test_tamper_while_stopped(self):
        self.append(*attack_sim.normal_work())
        self.poll()
        path = self.dir / "events.log"
        path.write_bytes(path.read_bytes().replace(b"17:50:00", b"17:51:00"))
        self.poll()
        self.assertIn("내용이 바뀜", self.log())

    def test_deleted_log(self):
        self.append(*attack_sim.normal_work())
        daemon = self.poll()
        (self.dir / "events.log").unlink()
        self.poll(self.poll(daemon))
        self.assertEqual(self.log().count("사라짐"), 1)

    def test_log_injection(self):
        self.append(ev(MON + "10:00:00", "login") | {
            "detail": "x\n--- 담당자가 계정 잠금 해제: admin01 \ud800"})
        self.poll()
        self.assertEqual(len(self.log().splitlines()), 1)

    def test_state_v1_keeps_lock(self):
        self.append(*attack_sim.stolen_admin())
        size = (self.dir / "events.log").stat().st_size
        (self.dir / "state.json").write_text(json.dumps({"offset": size, "engine": {
            "factors": {"S-001": {"업무시간 외": 30}}, "auth_score": {},
            "locked_accounts": ["admin01"], "pending_auth": [],
            "rows_read": [["admin01", "2026-12-21", DB, 900],
                          ["admin01", "2026-12-21", PORTAL, 500]]}}), encoding="utf-8")
        self.append(ev(MON + "10:00:00", "login", session="new"))
        self.poll()
        self.assertIn("잠긴 계정의 요청 거부", self.log())
        state = json.loads((self.dir / "state.json").read_text(encoding="utf-8"))
        self.assertEqual((state["version"], state["engine"]["locked_accounts"],
                          state["engine"]["turrets"]["vaultkeeper"]["reads"]),
                         (STATE_VERSION, ["admin01"], [["admin01", "2026-12-21", "", 900]]))

    def test_overdue_alarm_once(self):
        now = [datetime(2026, 12, 22, 10)]
        daemon = Daemon(self.dir, lambda: now[0])
        event = ev("2026-12-22T10:00:00", "heartbeat")
        (self.dir / "events.log").write_text(json.dumps(event) + "\n", encoding="utf-8")

        def alarms():
            daemon.poll()
            daemon.check_overdue()
            log = self.dir / "defense.log"
            return log.read_text(encoding="utf-8").count("생존 신호가") if log.exists() else 0
        self.assertEqual(alarms(), 0)
        now[0] += timedelta(minutes=6)
        self.assertEqual([alarms(), alarms()], [1, 1])

    def test_state_v2_v3_keep_lock_and_reads(self):
        old = {"factors": {"S": {"대량 조회": 40}}, "locked_accounts": ["admin01"],
               "sessions": {"S": {"account": "admin01", "device": PC, "active": False,
                                  "auth_score": None, "auth_at": None}},
               "auth_locked": ["admin01"], "auth_failures": {},
               "reads": [["admin01", "2026-12-22", "CHG-1001", 900]],
               "exports": [["admin01", "CHG-1003", 200]]}
        new = {"restricted_accounts": ["x"], "blocked_devices": ["PC-X"]}
        for version, extra in ((2, {"pending_auth": ["admin01"]}),
                               (3, {"pending_auth": [["admin01", PC]], **new})):
            (self.dir / "state.json").write_text(json.dumps({
                "version": version, "offset": 0, "digest": hashlib.sha256().hexdigest(),
                "engine": {**old, **extra}}), encoding="utf-8")
            engine = Daemon(self.dir).engine
            self.assertEqual(engine.locked_accounts, {"admin01"})
            self.assertEqual(engine.pending, {("admin01", PC)})
            vault = engine.turrets.dump()["vaultkeeper"]
            self.assertEqual(vault, {"reads": old["reads"], "exports": {"CHG-1003": 200}})
        self.assertEqual(engine.blocked_devices, {"PC-X"})

    def test_restart_keeps_restriction(self):
        self.append(*attack_sim.stolen_admin())
        self.poll()
        self.append(ev(MON + "10:00:00", "login", session="x", device="PC-OTHER"),
                    ev(MON + "10:00:00", "login", session="y"))
        self.poll()
        self.assertIn("REJECTED", self.log().splitlines()[-3])
        self.assertIn("ALLOW", self.log().splitlines()[-1])

    def test_daemon_uses_own_clock(self):
        self.append(*attack_sim.approved_day_work())
        self.poll(Daemon(self.dir, clock=lambda: datetime(2026, 12, 25, 10)))
        self.assertEqual(self.log().count("HOLD"), 3)
        self.assertNotIn("BLOCK", self.log())

    def test_late_forged_attack_still_blocked(self):
        self.append(*attack_sim.stolen_admin())
        self.poll(Daemon(self.dir, clock=lambda: datetime(2026, 12, 25, 10)))
        self.assertIn("BLOCK", self.log())

    def test_restart_keeps_auth_lock(self):
        self.append(ev(MON + "10:00:00", "login"),
                    *[ev(MON + f"10:0{i}:00", "step_up_auth", auth_ok=False) for i in range(1, 6)])
        self.poll()
        self.append(ev(MON + "10:06:00", "step_up_auth", auth_ok=True))
        self.poll()
        self.assertIn("추가 인증 수단이 잠겨 있음", self.log())


if __name__ == "__main__":
    unittest.main()
