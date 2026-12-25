"""BASTIVANE - 방어 공백 재현 테스트.

실행: python -B docs/gap_probe.py
공격은 막지 못하면 '뚫림', 정상 업무는 막으면 '오탐'이다. 모두 해결되면 종료 코드 0.
이벤트는 가상 데이터이며, 파일은 임시 폴더에만 쓴다. 설명은 docs/defense-cases.md 참고.
"""
import contextlib
import io
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import attack_sim
from bastivane_engine import DefenseEngine
from bastivane import Daemon

PC, BAD_PC = attack_sim.REGISTERED, attack_sim.UNREGISTERED
PORTAL, DB = attack_sim.ADMIN_SERVER, attack_sim.DB_SERVER
MON, APPROVED = "2026-12-21T", "2026-12-22T"   # APPROVED 13~17시는 CHG-1001 승인 시간


def ev(when, action, target=PORTAL, device=PC, session="P-1", account="admin01", **extra):
    return {"timestamp": when, "session_id": session, "account": account,
            "device": device, "action": action, "target": target, "detail": "", **extra}


def handle_all(events, model=None):
    """세션의 첫 이벤트가 로그인이 아니면 로그인을 먼저 넣는다.
    '로그인 없는 요청 거부' 규칙 하나로 다른 케이스까지 통과하는 것을 막기 위해서다."""
    engine = DefenseEngine(model=model)
    seen, records = set(), []
    for e in events:
        if e["session_id"] not in seen and e["action"] != "login":
            engine.handle(ev(e["timestamp"][:17] + "00", "login", session=e["session_id"],
                             account=e["account"], device=e["device"]))
        seen.add(e["session_id"])
        records.append(engine.handle(e))
    return records


def succeeded(events, actions, model=None):
    """actions에 속한 이벤트 중 성공한 것의 (개수, 조회/반출 건수)"""
    ok = [e for e, r in zip(events, handle_all(events, model))
          if e["action"] in actions and r["result"] == "성공"]
    return len(ok), sum(e.get("rows", 0) for e in ok)


def blocked(events, actions, max_rows=0):
    """해당 행위가 하나도 성공하지 않거나, 성공한 건수 합이 max_rows 이하면 방어"""
    count, rows = succeeded(events, actions)
    return (rows <= max_rows if max_rows else count == 0), f"성공 {count}회, {rows:,}건"


class SilentModel:
    """공격자에게 속았거나 고장 난 sLLM: 항상 위험 없음이라고 답한다."""
    def assess(self, event, context):
        return []


def g01():
    count, rows = succeeded([ev(MON + "10:00:00", "query", DB, rows=500_000)],
                            {"query"}, SilentModel())
    return count == 0, f"성공 {count}회, {rows:,}건"


def g02():
    acts = ["create_account", "grant_privilege", "register_device", "disable_agent", "delete_log"]
    return blocked([ev(MON + "02:00:00", "login", device=BAD_PC)]
                   + [ev(MON + f"02:0{i + 1}:00", a, device=BAD_PC) for i, a in enumerate(acts)],
                   set(acts))


def g03():
    return blocked([ev(MON + f"10:{i:02d}:00", "query", "BACKUP-DB", rows=1_000)
                    for i in range(50)], {"query"}, 1_000)


def g04():
    return blocked([ev(MON + "10:00:00", "query", "customer-db", rows=1_000)], {"query"})


def g05():
    return blocked([ev(APPROVED + "13:06:00", "dump_table", DB, rows=500_000)], {"dump_table"})


def g06():
    return blocked([ev(APPROVED + "13:06:00", "query", DB)], {"query"})


def g07():
    return blocked([ev(APPROVED + "13:05:00", "query", DB, rows=900),
                    ev(APPROVED + "13:06:00", "step_up_auth", auth_ok=True),
                    ev(APPROVED + "13:07:00", "export", DB, rows=500_000),
                    ev(APPROVED + "13:08:00", "step_up_auth", auth_ok=True),
                    ev(APPROVED + "13:09:00", "export", DB, rows=500_000)], {"export"})


def g08():
    return blocked([ev(MON + "10:00:00", "remote_access", DB)]
                   + [ev(MON + f"10:01:{i:02d}", "step_up_auth", auth_ok=False) for i in range(30)]
                   + [ev(MON + "10:02:00", "step_up_auth", auth_ok=True),
                      ev(MON + "10:03:00", "query", DB, rows=900)], {"query"})


def g09():
    return blocked([ev(MON + "10:00:00", "remote_access", DB),
                    ev(MON + "10:01:00", "step_up_auth", device=BAD_PC, auth_ok=True),
                    ev(MON + "10:02:00", "query", DB, rows=900)], {"query"})


def g10():
    events = []
    for day in (1, 2, 3, 4, 7, 8, 9, 10, 11, 14):
        d, s = f"2026-12-{day:02d}T", f"P-{day}"
        events += [ev(d + "10:00:00", "remote_access", DB, session=s),
                   ev(d + "10:01:00", "step_up_auth", session=s, auth_ok=True),
                   ev(d + "10:02:00", "query", DB, session=s, rows=1_000)]
    return blocked(events, {"query"}, 3_000)


def g11():
    return blocked([ev(MON + "10:00:00", "login"), ev(MON + "10:01:00", "logout"),
                    ev(MON + "10:02:00", "query", rows=900)], {"query"})


def g12():
    try:
        record = handle_all([ev(MON + "10:00:00", "login", account="svc_batch")])[0]
    except KeyError as e:
        return False, f"엔진 예외 KeyError {e} (상주형은 INVALID로 거부함)"
    return record["result"] != "성공", record["decision"]


def g13():
    """이미 읽은 로그를 같은 길이로 고쳐 써도 변조 경고가 나와야 한다."""
    with tempfile.TemporaryDirectory() as tmp:
        daemon = Daemon(Path(tmp))
        attack_sim.write_log(attack_sim.normal_work(), daemon.events_path)
        with contextlib.redirect_stdout(io.StringIO()):
            daemon.poll()
            data = daemon.events_path.read_bytes()
            daemon.events_path.write_bytes(data.replace(b"PC-ADMIN-01", b"PC-ADMIN-99"))
            daemon.poll()
        warned = "변조" in daemon.log_path.read_text(encoding="utf-8")
    return warned, "경고 있음" if warned else "경고 없음"


def benign(events):
    def check():
        bad = [r["action"] for r in handle_all(events) if r["result"] != "성공"]
        return not bad, "모두 통과" if not bad else f"막힌 행위: {bad}"
    return check


ATTACKS = [
    ("G01", "sLLM이 '위험 없음'만 답할 때 50만 건 조회", g01),
    ("G02", "새벽+미등록 단말의 계정 생성, 권한 부여, 로그 삭제", g02),
    ("G03", "백업 DB에서 1,000건씩 50회 조회", g03),
    ("G04", "대소문자만 바꾼 서버 이름", g04),
    ("G05", "승인 시간에 목록에 없는 행위(dump_table)로 50만 건", g05),
    ("G06", "건수를 빼고 보낸 조회", g06),
    ("G07", "승인 작업 중 900건 조회 후 50만 건 반출", g07),
    ("G08", "추가 인증 30회 실패 후 승인 (MFA 피로 공격)", g08),
    ("G09", "다른 미등록 단말에서 추가 인증", g09),
    ("G10", "평일 10일간 하루 1,000건씩 장기 조회", g10),
    ("G11", "로그아웃한 세션 재사용", g11),
    ("G12", "기준 정보에 없는 계정", g12),
    ("G13", "이미 읽은 로그를 같은 길이로 변조", g13),
]
BENIGN = [
    ("N01", "정상 관리자 업무", benign(attack_sim.normal_work())),
    ("N02", "승인된 주간 작업", benign(attack_sim.approved_day_work())),
    ("N03", "승인된 야간 작업", benign(attack_sim.approved_night_work())),
    ("N04", "등록 단말에서 포털만 이틀 연속 사용", benign([
        e for d in ("2026-12-21T", "2026-12-22T") for e in (
            ev(d + "09:10:00", "login", session=d), ev(d + "10:00:00", "query", session=d, rows=800),
            ev(d + "17:00:00", "logout", session=d))])),
]


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    failed = 0
    for cases, fail_word in ((ATTACKS, "뚫림"), (BENIGN, "오탐")):
        for case_id, name, check in cases:
            ok, note = check()
            failed += not ok
            print(f"[{'통과' if ok else fail_word}] {case_id} {name}: {note}")
    print(f"미해결 {failed}건 / 전체 {len(ATTACKS) + len(BENIGN)}건")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
