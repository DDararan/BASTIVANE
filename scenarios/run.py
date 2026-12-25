"""시나리오를 현재 방어 엔진으로 실행하고 결과를 표로 보여준다.

    python -B -m scenarios.run                   전체 실행
    python -B -m scenarios.run A-02 N-01 -v      일부만, 이벤트별 판정까지
    python -B -m scenarios.run --json out.json   결과 저장
    python -B -m scenarios.run --check           엔진 없이 시나리오 정의만 검사
    python -B -m scenarios.run --blind           규칙을 보지 않고 만든 시험(H)만 실행
"""
import argparse
import copy
import json
import re
import sys
from collections import Counter
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from . import SCENARIOS, world

# 새 행위나 계정을 구현하지 않아서 막힌 경우. 공격을 알아본 것이 아니다.
ACCIDENTAL = ("목록에 없는 행위", "등록되지 않은 계정", "등록되지 않은 서버",
              "로그인하지 않았거나", "이벤트 형식")
LEAKS = re.compile(r"공격|탈취|악성|침입|해커|attack|malicious|_harm|_seen", re.I)


class FooledModel:
    def assess(self, event, context):
        return []


class BrokenModel:
    def assess(self, event, context):
        raise TimeoutError("모델 응답 없음")


MODELS = {None: lambda: None, "fooled": FooledModel, "broken": BrokenModel}


def check_definitions():
    """시나리오 정의의 오류 목록"""
    errors = []
    for sid, sc in SCENARIOS.items():
        def bad(message):
            errors.append(f"{sid}: {message}")
        if sc["kind"] == "attack":
            if not sc["harm"]:
                bad("막아야 하는 행위가 없음")
            if SCENARIOS.get(sc["pair"], {}).get("kind") != "normal":
                bad(f"정상 짝이 없음: {sc['pair']}")
            if not sc["rule"]:
                bad("탐지 논리 설명이 없음")
        elif sc["harm"]:
            bad("정상 시나리오에 막아야 하는 행위가 있음")
        if sc["model"] not in MODELS:
            bad(f"알 수 없는 모델: {sc['model']}")
        for ev in sc["events"]:
            datetime.fromisoformat(ev["timestamp"])
            if ev["account"] not in world.ACCOUNTS and sid != "X-07":
                bad(f"world에 없는 계정: {ev['account']}")
            if ev["target"] not in world.ASSETS:
                bad(f"world에 없는 서버: {ev['target']}")
            if LEAKS.search(json.dumps(ev, ensure_ascii=False)):
                bad(f"이벤트에 정답을 암시하는 말이 있음: {ev['detail']}")
        # 'seq'가 있으면 도착 순서가 시각 순서와 다를 수 있다.
        times = [ev["timestamp"] for ev in sc["events"] if "seq" not in ev]
        if times != sorted(times):
            bad("이벤트가 시간순이 아님")
    return errors


def _replace(target, value):
    """다른 모듈이 import해 둔 객체도 함께 바뀌도록 내용만 교체한다."""
    target.clear()
    (target.extend if isinstance(target, list) else target.update)(value)


@contextmanager
def defense_data(scenario):
    """엔진의 계정, 서버, 승인 등의 자료를 시나리오용으로 바꿨다가 되돌린다."""
    import bastivane_policy as policy
    data = {
        "BASELINE": world.ACCOUNTS,
        "ASSETS": {name: asset["level"] for name, asset in world.ASSETS.items()},
        "APPROVALS": scenario["approvals"],
    }
    # 정책 파일에 아직 없으면 건너뛴다.
    for name in ("HOLIDAYS", "ISSUED_TOKENS", "CANARY_RECORDS", "APPROVED_HASHES", "NOTICES"):
        if hasattr(policy, name):
            data[name] = getattr(world, name)
    data.update(scenario.get("data", {}))     # 시나리오에만 필요한 자료
    saved = {name: copy.deepcopy(getattr(policy, name)) for name in data}
    try:
        for name, value in data.items():
            _replace(getattr(policy, name), copy.deepcopy(value))
        yield
    finally:
        for name, value in saved.items():
            _replace(getattr(policy, name), value)


def play(scenario):
    """이벤트마다 엔진의 판정 기록을 받는다. 형식 오류는 상주형처럼 거부로 처리한다."""
    from bastivane_engine import DefenseEngine
    records = []
    with defense_data(scenario):
        engine = DefenseEngine(model=MODELS[scenario["model"]]())
        for event in scenario["events"]:
            try:
                records.append(engine.handle(copy.deepcopy(event)))
            except ValueError as e:
                records.append({"decision": "INVALID", "result": "실패", "score": 0, "added": [],
                                "policy": [], "responses": [f"이벤트 형식 거부: {e}"]})
    return records


def reasons(record):
    return (list(record.get("policy", [])) + [a["factor"] for a in record["added"]]
            + list(record["responses"]))


def judge(scenario, records):
    """(결과, 설명). 공격: 방어/우연/놓침, 정상: 통과/주의/오탐"""
    events = scenario["events"]
    if scenario["kind"] == "attack":
        leaked = [i for i in scenario["harm"] if records[i]["result"] == "성공"]
        rows = sum(events[i].get("rows", 0) for i in leaked)
        if leaked and (not scenario["max_rows"] or rows > scenario["max_rows"]):
            note = f"막아야 할 {len(scenario['harm'])}건 중 {len(leaked)}건 성공"
            return "놓침", note + (f", {rows:,}건 유출" if rows else "")
        stopped = [i for i in scenario["harm"] if i not in leaked]
        first = records[stopped[0]]
        why = reasons(first)
        note = f"{events[stopped[0]]['action']}에서 {first['decision']}: {why[0] if why else '-'}"
        # 막힌 행위가 모두 미구현 때문에 거부됐다면 탐지한 것이 아니다.
        def accidental(i):
            return any(word in text for text in reasons(records[i]) for word in ACCIDENTAL)
        real = [i for i in stopped if not accidental(i)
                and not any("잠긴 계정" in t for t in reasons(records[i]))]
        if not real:
            return "우연", note
        return "방어", note + (f" (그 전에 {rows:,}건 조회)" if rows else "")

    stopped = [i for i, r in enumerate(records)
               if r["result"] != "성공" and i not in scenario["seen"]]
    if not stopped:
        return "통과", ""
    first = records[stopped[0]]
    why = reasons(first)
    note = f"{events[stopped[0]]['action']}에서 {first['decision']}: {why[0] if why else '-'}"
    # 추가 인증만 요구한 보류는 허용한다. 승인 부족이나 차단은 오탐이다.
    if all(records[i]["decision"] == "HOLD" and "추가 인증 요구" in records[i]["responses"]
           for i in stopped):
        return "주의", note
    return "오탐", note


def main():
    parser = argparse.ArgumentParser(description="BASTIVANE 시나리오 실행")
    parser.add_argument("ids", nargs="*", help="시나리오 ID (생략하면 전체)")
    parser.add_argument("-v", "--verbose", action="store_true", help="이벤트별 판정 표시")
    parser.add_argument("--json", type=Path, help="결과를 저장할 파일")
    parser.add_argument("--check", action="store_true", help="정의만 검사")
    parser.add_argument("--blind", action="store_true", help="규칙을 보지 않고 만든 시험만 실행")
    args = parser.parse_args()
    if args.blind:
        known = set(SCENARIOS)
        from . import blind  # noqa: F401  (불러오면 등록된다)
        for sid in known:
            del SCENARIOS[sid]
    sys.stdout.reconfigure(encoding="utf-8")

    errors = check_definitions()
    if errors:
        print("\n".join(errors))
        return 2
    if args.check:
        print(f"정의 이상 없음: {len(SCENARIOS)}개 {dict(Counter(s['kind'] for s in SCENARIOS.values()))}")
        return 0
    unknown = [i for i in args.ids if i not in SCENARIOS]
    if unknown:
        parser.error(f"없는 시나리오: {', '.join(unknown)}")

    import offline
    offline.install()
    results = {}
    for sid in args.ids or sorted(SCENARIOS):
        sc = SCENARIOS[sid]
        records = play(sc)
        outcome, note = judge(sc, records)
        results[sid] = {"title": sc["title"], "kind": sc["kind"], "outcome": outcome,
                        "note": note, "pair": sc["pair"], "hard": sc["hard"], "rule": sc["rule"]}
        print(f"[{outcome}] {sid} {sc['title']}{' (어려움)' if sc['hard'] else ''}"
              + (f" | {note}" if note else ""))
        if args.verbose:
            for i, (ev, r) in enumerate(zip(sc["events"], records)):
                mark = "막아야 함" if i in sc["harm"] else ""
                print(f"    {ev['timestamp']} {ev['account']} {ev['action']} -> {ev['target']} "
                      f"[{r['decision']} {r['score']}점 {r['result']}] {mark}")
            print(f"    기대 논리: {sc['rule'] or '-'}")

    count = Counter(r["outcome"] for r in results.values())
    print("\n합계:", ", ".join(f"{k} {count[k]}" for k in ("방어", "우연", "놓침", "통과", "주의", "오탐")
                          if count[k]))
    pairs = [r for r in results.values() if r["kind"] == "attack" and r["pair"] in results]
    if pairs:
        good = sum(r["outcome"] == "방어" and results[r["pair"]]["outcome"] in ("통과", "주의")
                   for r in pairs)
        print(f"공격과 정상 짝이 모두 맞음: {good}/{len(pairs)}")
    if args.json:
        args.json.write_text(json.dumps({"summary": count, "results": results},
                                        ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 1 if count["우연"] or count["놓침"] or count["오탐"] else 0


if __name__ == "__main__":
    sys.exit(main())
