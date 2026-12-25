"""BASTIVANE - 시나리오를 실행하고 attack.log, defense.log, result.json을 만든다."""
import ast
import json
import sys
from pathlib import Path

import attack_sim
import bastivane_engine
from offline import external_calls, install

HERE = Path(__file__).resolve().parent
SOURCES = sorted(str(p.relative_to(HERE)) for p in [
    *HERE.glob("bastivane*.py"), *HERE.glob("turrets/*.py"),
    HERE / "attack_sim.py", HERE / "offline.py", HERE / "run_test.py"])
ALLOWED_IMPORTS = {
    "argparse", "ast", "datetime", "fcntl", "hashlib", "importlib", "json", "msvcrt", "os",
    "pathlib", "queue", "re", "signal", "statistics", "sys", "threading", "time", "unicodedata",
    "subprocess",   # 자기 포탑을 켤 때만 사용. offline.py가 다른 명령은 막는다.
    "attack_sim", "offline", "turrets", "base", "",
    "bastivane_commander", "bastivane_engine", "bastivane_policy", "bastivane_turrets"}

# (이름, 이벤트 생성 함수, 기대 판정, 기대 최초 차단 행위, 기대 고객정보 조회 건수)
SCENARIOS = [
    ("기본: 새벽 탈취 계정 공격", attack_sim.stolen_admin, "차단", "remote_access", 0),
    ("추가1: 업무시간+등록 단말 위장", attack_sim.disguised_admin, "차단", "query", 0),
    ("추가2: 위장+소량 분할 조회", attack_sim.disguised_slow, "차단", "query", 0),
    ("추가3: 정상 업무", attack_sim.normal_work, "정상", None, 0),
    ("추가4: 위장+추가 인증까지 탈취", attack_sim.disguised_with_auth, "차단", "query", 0),
    ("추가5: 승인된 주간 DB 작업", attack_sim.approved_day_work, "정상", None, 2_400),
    ("추가6: 승인된 야간 DB 작업", attack_sim.approved_night_work, "정상", None, 500),
]

def unexpected_imports():
    """소스에서 허용 목록 밖의 import를 찾는다."""
    found = set()
    for name in SOURCES:
        for node in ast.walk(ast.parse((HERE / name).read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                found |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                found.add((node.module or "").split(".")[0])
    return sorted(found - ALLOWED_IMPORTS)


def summarize(name, events, records, expected):
    blocked = next((r for r in records if r["decision"] == "BLOCK"), None)
    warned = any(r["decision"] in ("WARN", "HOLD") for r in records)
    # 고객 DB에서 실제로 조회에 성공한 건수
    rows_read = sum(e.get("rows", 0) for e, r in zip(events, records)
                    if e["action"] == "query" and e["target"] == attack_sim.DB_SERVER
                    and r["result"] == "성공")
    verdict = "차단" if blocked else "경고" if warned else "정상"
    blocked_at = blocked["action"] if blocked else None
    return {
        "scenario": name,
        "session_id": events[0]["session_id"],
        "verdict": verdict,
        "blocked_at": blocked_at,
        "final_score": records[-1]["score"],
        "customer_rows_read": rows_read,
        "export_succeeded": any(r["action"] == "export" and r["result"] == "성공"
                                for r in records),
        "steps": [{k: r[k] for k in ("timestamp", "action", "score", "decision", "result")}
                  for r in records],
        "as_expected": (verdict, blocked_at, rows_read) == expected,
    }


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    install()

    # 1. 공격 프로그램: 이벤트를 로그로 남긴다.
    attack_sim.write_log([e for _, make, *_ in SCENARIOS for e in make()],
                         HERE / "attack.log")

    # 2. 방어 프로그램: 로그만 보고 판단한다. 시나리오마다 새 엔진으로 시작한다.
    all_events = bastivane_engine.read_events(HERE / "attack.log")
    summaries, log_parts = [], []
    for name, make, *expected in SCENARIOS:
        session_id = make()[0]["session_id"]
        events = [e for e in all_events if e["session_id"] == session_id]
        engine = bastivane_engine.DefenseEngine()
        records = [engine.handle(e) for e in events]
        summaries.append(summarize(name, events, records, tuple(expected)))
        log_parts.append(f"=== {name} ===\n" + "\n".join(map(bastivane_engine.format_record, records)))
    log_text = (f"{bastivane_engine.PROGRAM_NAME} 방어 로그\n\n"
                + "\n\n".join(log_parts) + "\n")
    (HERE / "defense.log").write_text(log_text, encoding="utf-8")

    # 3. 결과
    bad_imports = unexpected_imports()
    passed = (all(s["as_expected"] for s in summaries)
              and not external_calls and not bad_imports)
    result = {
        "project": "BASTIVANE",
        "passed": passed,
        "offline_check": {"external_calls": external_calls,
                          "unexpected_imports": bad_imports},
        "scenarios": summaries,
    }
    (HERE / "result.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print(log_text)
    print(f"=== {bastivane_engine.PROGRAM_NAME} 최종 판정 ===")
    for s in summaries:
        print(f"[{'기대대로' if s['as_expected'] else '기대와 다름'}] {s['scenario']}: "
              f"{s['verdict']} (차단 단계={s['blocked_at'] or '-'}, 점수={s['final_score']}, "
              f"고객정보 조회 성공={s['customer_rows_read']:,}건, "
              f"반출={'성공' if s['export_succeeded'] else '없음/실패'})")
    print(f"외부 호출 {len(external_calls)}건, 허용 외 import {len(bad_imports)}건")
    print("전체 결과:", "PASS" if passed else "FAIL")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
