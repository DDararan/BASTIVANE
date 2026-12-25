"""BASTIVANE(바스티베인) - 블라인드 80문제 채점. 실행: python -B blindtest/score.py [2] [-v]  (2: 2차 문제)

문제(cases.json)는 방어 규칙을 보지 않은 별도 에이전트가 GUIDE.md만 읽고 만들었다.
첫 결과는 first_result.json에 있다. 그 뒤의 점수는 문제를 보고 규칙을 고친 것이라 탐지율이 아니다.
"""
import copy, json, sys
from collections import Counter
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1])); sys.stdout.reconfigure(encoding="utf-8")
import bastivane_policy as policy
from bastivane_engine import DefenseEngine
from scenarios.run import ACCIDENTAL, defense_data, reasons
from test_patterns import PROFILES
HERE = Path(__file__).parent
SETS = {"approved_programs", "approved_dests", "approved_hashes", "canary_records", "canary_keys", "collectors"}
EXCUSES = ACCIDENTAL + ("잠긴 계정", "차단된 단말")
def asset(p):
    return {k: (set(v) if k in ("devices", "servers", "clients") else tuple(v) if k == "work_hours" else v) for k, v in p.items()}
def play(c):
    d = c.get("data", {}); names = [k.upper() for k in d if k not in ("approvals", "accounts", "assets")]
    apps = [{**a, "actions": set(a["actions"])} for a in d.get("approvals", [])]
    with defense_data({"approvals": apps}):
        saved = {n: copy.deepcopy(getattr(policy, n)) for n in names}
        try:
            policy.ASSETS.update({"AD-DC": "core", "HV-MGR": "core", "PAY-SWITCH": "core", **d.get("assets", {})})
            for a, x in PROFILES.items(): policy.BASELINE[a].update(copy.deepcopy(x))
            for a, x in d.get("accounts", {}).items():
                policy.BASELINE.setdefault(a, {"work_hours": (9, 18), "devices": set(), "servers": set(), "max_rows": 1000}).update(asset(x))
            for n in names:
                v = d[n.lower()]
                if n == "API_KEYS": v = {k: set(x) for k, x in v.items()}
                getattr(policy, n).update(set(v) if n.lower() in SETS else copy.deepcopy(v))
            eng, out = DefenseEngine(), []
            for ev in c["events"]:
                try: out.append(eng.handle(copy.deepcopy(ev)))
                except ValueError as e: out.append({"decision": "INVALID", "result": "실패", "score": 0, "added": [], "policy": [], "responses": [f"이벤트 형식 거부: {e}"]})
            return out
        finally:
            for n, v in saved.items():
                getattr(policy, n).clear(); getattr(policy, n).update(v)
def excused(r): return any(w in t for t in reasons(r) for w in EXCUSES)
def judge(c, rec):
    if c["kind"] == "attack":
        leaked = [i for i in c["harm"] if rec[i]["result"] == "성공"]
        if len(leaked) > c.get("tolerate", 0): return "놓침", f"{len(leaked)}/{len(c['harm'])} 성공"
        stopped = [i for i in c["harm"] if i not in leaked]
        note = f"새어나감 {len(leaked)}" if leaked else ""
        if any(not excused(rec[i]) for i in stopped): return "방어", note
        if any(r["decision"] in ("BLOCK", "HOLD") and not excused(r) for r in rec[:stopped[0]]): return "조기", note
        return "우연", note
    stop = [r for e, r in zip(c['events'], rec) if r['result'] != '성공' and e['action'] != 'login_failed' and e.get('auth_ok') is not False]
    if not stop: return "통과", ""
    return ("주의" if all(r["decision"] == "HOLD" and "추가 인증 요구" in r["responses"] for r in stop) else "오탐"), ""
if __name__ == "__main__":
    cases = json.loads((HERE / ("round2" if "2" in sys.argv else "") / "cases.json").read_text(encoding="utf-8"))
    res, n, lv = {}, Counter(), Counter()
    for c in cases:
        rec = play(c); o, note = judge(c, rec); n[o] += 1; lv[c["level"], o] += 1
        res[c["id"]] = {"title": c["title"], "level": c["level"], "outcome": o, "note": note}
        print(f"[{o}] {c['id']} ({c['level']}) {c['title']} {note}")
        if o in ("놓침", "우연", "오탐", "주의") or "-v" in sys.argv:
            print("     단서:", c["clue"])
            for i, (e, r) in enumerate(zip(c["events"], rec)):
                if c["kind"] == "attack" or r["result"] != "성공":
                    print(f"     {i}{'*' if i in c['harm'] else ' '} {e['timestamp'][5:16]} {e['account']} {e['action']}>{e['target']} {r['decision']} {r['score']} {reasons(r)[:3]}")
    print(dict(n)); print({f"{a}/{b}": v for (a, b), v in sorted(lv.items())})
