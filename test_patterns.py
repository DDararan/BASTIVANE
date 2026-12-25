"""BASTIVANE(바스티베인) - docs/patterns의 공격 패턴 시험. 실행: python -B test_patterns.py [-v]

문서의 시험 이벤트(공격과 정상 짝)를 그대로 읽어 판정한다. 문서에 없는 승인, 검사 기록 같은
방어 쪽 자료만 여기서 채운다. 이어서 시각, 간격, 금액을 바꾼 변형도 확인한다.

  방어 : 막아야 할 행위를 모두 막았고, 그중 하나 이상은 그 행위를 알아보고 막음
  조기 : 막아야 할 행위 전에 이미 차단되어 뒤의 행위는 규칙이 시험되지 않음
"""
import copy
import json
import random
import re
import sys
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

import bastivane_policy as policy
from bastivane_engine import DefenseEngine
from scenarios.run import ACCIDENTAL, defense_data, reasons

DOCS = Path(__file__).resolve().parent / "docs" / "patterns"

# 문서가 "시험할 때 채우라"고 한 자료
DATA = {
    "ISSUED_TOKENS": {"T-6000": "svc_was", "T-6001": "svc_was"},   # 훔친 토큰도 발급은 정상
    "APPROVED_PROGRAMS": {"approved_vpn", "approved_remote_support"},
    "MEDIA_SCANS": {"SCAN-88": "U-07"},
    "API_KEYS": {"K-1": {"WAS-01"}},
    "REGISTERED_TOOLS": {"read_ticket": {"hash": "t-1", "kind": "read"},
                         "read_file": {"hash": "t-2", "kind": "read"},
                         "send_message": {"hash": "t-3", "kind": "send"},
                         "summarize": {"hash": "t-4", "kind": "other"}},
    "CASES": {f"CASE-{i}": f"R-{300 + i}" for i in range(14)},
}
PROFILES = {
    "svc_was": {"clients": {"sync/2.4"}, "tables": ["case"]},
    "vendor01": {"contract_servers": ["WAS-01", "CORE-BANK"], "location": "본사A",
                 "servers": {"ADMIN-PORTAL", "WAS-01", "CORE-BANK"}, "hourly_amount": 100_000_000},
}


def load():
    """{번호: {title, attack, normal, harm}}"""
    found = {}
    for path in sorted(DOCS.glob("W-*.md")):
        text = path.read_text(encoding="utf-8")
        attack, normal = [[json.loads(line) for line in block.strip().splitlines()]
                          for block in re.findall(r"```jsonl\n(.*?)```", text, re.S)]
        harm = [int(n) - 1 for n in re.findall(
            r"\d+", re.search(r"막아야 하는 이벤트: ([\d, ]+)", text)[1])]
        found[path.name[:4]] = {"title": text.splitlines()[0].split(" ", 2)[2],
                                "attack": attack, "normal": normal, "harm": harm}
    return found


def approvals(events):
    """정상 이벤트의 ticket마다 같은 내용의 승인을 만든다. 공격에는 승인이 없다."""
    made = {}
    for ev in events:
        if "ticket" in ev:
            at = datetime.fromisoformat(ev["timestamp"])
            key = ev["ticket"], ev["account"], ev["device"], ev["target"]
            a = made.setdefault(key, {
                "ticket": key[0], "account": key[1], "device": key[2], "target": key[3],
                "actions": set(), "start": (at - timedelta(minutes=30)).isoformat(),
                "max_rows": 1_000, "requester": key[1], "approver": "lead01"})
            a["actions"].add(ev["action"])
            a["end"] = (at + timedelta(hours=2)).isoformat()
            a["max_amount"], a["max_count"] = ev.get("amount", 0), ev.get("count", 0)
    return list(made.values())


def play(events, tickets=(), profiles=PROFILES):
    with defense_data({"approvals": list(tickets)}):
        saved = {k: copy.deepcopy(getattr(policy, k)) for k in DATA}
        try:
            policy.ASSETS.update({"AD-DC": "core", "HV-MGR": "core", "PAY-SWITCH": "core"})
            for name, value in DATA.items():
                getattr(policy, name).update(copy.deepcopy(value))
            for account, extra in profiles.items():
                policy.BASELINE[account].update(copy.deepcopy(extra))
            engine = DefenseEngine()
            return [engine.handle(dict(ev)) for ev in events]
        finally:
            for name, value in saved.items():
                getattr(policy, name).clear()
                getattr(policy, name).update(value)


def judge_attack(records, harm):
    if any(records[i]["result"] == "성공" for i in harm):
        return "놓침"
    excuses = ACCIDENTAL + ("잠긴 계정", "차단된 단말")
    known = [i for i in harm if not any(w in t for t in reasons(records[i]) for w in excuses)]
    if known:
        return "방어"
    early = [r for r in records[:harm[0]] if r["decision"] in ("BLOCK", "HOLD")
             and not any(w in t for t in reasons(r) for w in excuses)]
    return "조기" if early else "우연"


def judge_normal(records):
    stopped = [r for r in records if r["result"] != "성공"]
    if not stopped:
        return "통과"
    asked = all(r["decision"] == "HOLD" and "추가 인증 요구" in r["responses"] for r in stopped)
    return "주의" if asked else "오탐"


def vary(events, rng):
    """순서는 그대로 두고 시작 시각, 간격, 금액을 바꾼다. 세션 이름도 바꾼다."""
    first = datetime.fromisoformat(events[0]["timestamp"])
    scale = {}      # 같은 거래의 등록과 승인은 같은 금액으로 남긴다
    at, last, out = first + timedelta(minutes=rng.randint(-20, 20)), first, []
    for ev in copy.deepcopy(events):
        now = datetime.fromisoformat(ev["timestamp"])
        at, last = at + (now - last) * rng.uniform(.6, 1.0), now
        ev.update(timestamp=at.isoformat(), session_id=ev["session_id"] + "-v")
        for key in ("amount", "bytes"):
            if key in ev:
                ev[key] = int(ev[key] * scale.setdefault((key, ev[key]), rng.uniform(.8, 1.2)))
        out.append(ev)
    return out


def isolated(patterns):
    """앞 단계에서 이미 막혀 시험되지 않은 규칙을 따로 확인한다: (이름, 이벤트, 막아야 할 순번)"""
    def pick(pid, keep, drop=(), **change):
        return [{**{k: v for k, v in ev.items() if k not in drop}, **change}
                for i, ev in enumerate(patterns[pid]["attack"]) if i in keep]

    def day(events):
        return [{**ev, "timestamp": ev["timestamp"][:11] + "14" + ev["timestamp"][13:]}
                for ev in events]
    everything = range(99)
    yield "W-02 이력 삭제만", pick("W-02", {0, 5}), [1]
    yield "W-04 약한 암호화 표시 없음", pick("W-04", everything, ("cipher",)), [10, 11, 12]
    yield "W-08 전원 차단만", pick("W-08", {0, *range(3, 11)}), list(range(1, 9))
    yield "W-09 실행만", pick("W-09", {0, 2}), [1]
    yield "W-09 숨김 폴더만", pick("W-09", {0, 3}), [1]
    yield "W-10 키 읽기만", pick("W-10", {0, 1, 2}, ("parent",)), [2]
    yield "W-10 연속 배포만", pick("W-10", {0, 3, 4, 5, 6}), [3, 4]
    yield "W-12 비밀키 검색만", pick("W-12", {0, 9}), [1]
    yield "W-13 작업 삭제만", day(pick("W-13", {0, 2})), [1]
    yield "W-13 디스크 압축만", day(pick("W-13", {0, 3})), [1]
    yield "W-14 업무시간", day(pick("W-14", everything)), [5, 6, 7, 8]
    yield "W-14 소액", pick("W-14", everything, amount=100_000), [5, 6, 7, 8]
    yield "W-15 기록 삭제만", day(pick("W-15", {0, 2})), [1]
    yield "W-15 출력 중단만", day(pick("W-15", {0, 3})), [1]
    yield "W-16 거짓 승인만", day(pick("W-16", {0, 3})), [1]
    yield "W-18 사유 표시 없음", pick("W-18", everything, ("reason_code",)), [3, 4, 5]
    yield "W-19 접속 위치 정보 없음", pick("W-19", everything, ("src_host", "api_key")), list(range(10, 15))
    yield "W-19 1,000원씩", pick("W-19", everything, ("src_host", "api_key"), amount=1_000), list(range(10, 15))
    yield "W-20 보안 제품 중지만", day(pick("W-20", {0, 2})), [1]
    yield "W-20 안전모드만", day(pick("W-20", {0, 3})), [1]
    yield "W-21 등록된 도구만 사용", [
        {**ev, "tool_hash": {"read_file": "t-2"}.get(ev.get("object"), ev.get("tool_hash"))}
        for ev in patterns["W-21"]["attack"]], [3]


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    verbose, patterns, bad = "-v" in sys.argv, load(), []
    counts, pairs = Counter(), 0
    for pid, p in patterns.items():
        attack = play(p["attack"])
        normal = play(p["normal"], approvals(p["normal"]))
        a, n = judge_attack(attack, p["harm"]), judge_normal(normal)
        counts.update([a, n])
        pairs += a in ("방어", "조기") and n in ("통과", "주의")
        if a in ("놓침", "우연") or n == "오탐":
            bad.append(pid)
        print(f"[{a}/{n}] {pid} {p['title']}")
        if verbose or pid in bad:
            for kind, events, records in (("공격", p["attack"], attack), ("정상", p["normal"], normal)):
                for i, (ev, r) in enumerate(zip(events, records)):
                    mark = " *" if kind == "공격" and i in p["harm"] else ""
                    print(f"    {kind} {i + 1}{mark} {ev['action']} {r['decision']} {r['score']}점 "
                          f"{reasons(r)[:3]}")
    print("합계:", dict(counts), f"| 공격과 정상 짝이 모두 맞음 {pairs}/{len(patterns)}")

    print("\n앞 단계의 도움 없이 규칙 하나씩:")
    for name, events, harm in isolated(patterns):
        records = play(events)
        outcome = judge_attack(records, harm)
        print(f"[{outcome}] {name}")
        if outcome not in ("방어",):
            bad.append(name)
            print("   ", [(e["action"], r["decision"], reasons(r)[:2]) for e, r in zip(events, records)])

    rng, varied = random.Random(11), Counter()
    for pid, p in patterns.items():
        for _ in range(40):
            events = vary(p["attack"], rng)
            outcome = judge_attack(play(events), p["harm"])
            varied[outcome] += 1
            normal = vary(p["normal"], rng)
            result = judge_normal(play(normal, approvals(normal)))
            varied[result] += 1
            if outcome in ("놓침", "우연") or result == "오탐":
                bad.append(f"{pid} 변형 {outcome}/{result}")
    print("\n변형 (패턴마다 40개):", dict(varied))
    print("문제:", dict(Counter(bad)) or "없음")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
