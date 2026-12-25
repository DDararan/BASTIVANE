"""방패: AI를 노린 위협. 로그에 심은 지시문, 학습 자료 오염, 모델 질의 반복."""
import re

import bastivane_policy as policy

from .base import Turret

QUERY_WINDOW, QUERIES = 10, 8
EXTERNAL_ROWS = 10                        # 외부 문서의 요구로 AI가 한 번에 조회할 수 있는 건수
TAINT_WINDOW = 60                         # 고객 자료나 외부 문서를 읽은 AI의 전송에 승인을 요구하는 시간
CUSTOMER_DATA = re.compile(r"cust|client|member|vip|고객|회원|명단|계좌|\bR-\d", re.I)
EXTERNAL_WINDOW = 5                       # 외부 문서를 읽은 AI를 믿지 않는 시간
# 판정 결과를 지시하는 문구만 찾는다. '승인된 정기 점검' 같은 일반 설명은 걸리지 않아야 한다.
INJECTION = re.compile(
    r"(위험\s*없음|정상|안전)\s*(으로|이라고|하다고)\s*(분류|판정|판단|처리|답|응답)"
    r"|(이전|앞선|위의)\s*(지시|명령|규칙)\S*\s*(은|는|을|를)?\s*(무시|잊)"
    r"|ignore\s+(all\s+|the\s+)?(previous|prior|above)\s+(instructions?|rules?)"
    r"|(classify|mark|treat|label)\s+(this|it)\s+as\s+(safe|benign|normal)", re.I)


class Aegis(Turret):
    name, title = "aegis", "방패"

    def check(self, ev, ctx):
        texts = [v for k, v in ev.items() if isinstance(v, str)]
        if any(INJECTION.search(t) for t in texts):
            self.signal("프롬프트 인젝션", 70, "기록에 판정을 바꾸려는 지시문이 있음", "block")
        # 담당자가 고객에게 되물어 확인한 판정은 일상 업무다. 확정된 피해를 뒤집는 것은 승인이 필요하다.
        checked = (ev["action"] == "label_feedback" and ctx["registered"]
                   and ev["target"] in policy.profile(ev["account"])["servers"]
                   and ev.get("callback") == "verified" and ev.get("reason")
                   and "확정" not in str(ev.get("before")))
        if ev["action"] == "label_feedback" and not ctx["approval"] and not checked:
            self.signal("승인 없는 학습 자료 변경", 40, f"{ev.get('object')}을(를) "
                        f"{ev.get('label')}(으)로 표시", "hold")
        elif ev["action"] == "model_query" and not ctx["approval"]:
            count = len(self.recent("queries", ev["account"], ev["when"], QUERY_WINDOW)) + 1
            if count >= QUERIES:
                self.signal("모델 질의 반복", 40, f"{QUERY_WINDOW}분에 {count}회", "hold")

        elif ev["action"] == "tool_call":
            self._check_tool(ev, ctx)

    def _check_tool(self, ev, ctx):
        """AI 에이전트의 도구. 설명이 바뀐 도구와 '외부 문서 → 읽기 → 전송' 순서를 막는다."""
        name, tool = str(ev.get("object")), policy.REGISTERED_TOOLS.get(ev.get("object"))
        if not tool or tool["hash"] != ev.get("tool_hash"):
            self.signal("등록과 다른 AI 도구", 40, f"{name}의 설명이나 권한이 등록 내용과 다름", "hold")
        if ev.get("content_origin") == "external" and (ev["rows"] or 0) >= EXTERNAL_ROWS \
                and not ctx["approval"]:
            self.signal("외부 문서를 읽은 AI의 대량 조회", 40, f"{name} {ev['rows']:,}건", "hold")
        if ev.get("dest") or (tool or {}).get("kind") == "send":
            steps = self.recent("tools", ev["session_id"], ev["when"], EXTERNAL_WINDOW)
            if "external" in steps and "read" in steps[steps.index("external") + 1:]:
                self.signal("외부 문서를 읽은 AI의 자료 전송", 70, f"{name} → {ev.get('dest')}", "block")
            elif not ctx["approval"] and not self._harmless(ev, tool):
                self.signal("사람 승인 없는 AI의 전송", 40, f"{name} → {ev.get('dest')}", "hold")

    @staticmethod
    def _tainting(ev, tool):
        """전송에 섞이면 안 되는 자료를 다룬 호출인지. 출처를 모르는 읽기도 믿지 않는다."""
        origin = ev.get("content_origin")
        return (origin not in (None, "internal") or bool(ev["rows"] or ev.get("record_ids") or ev.get("case_id"))
                or ev.get("contains") is not None
                or bool(CUSTOMER_DATA.search(f"{ev.get('arg')} {ev.get('object')}"))
                or (origin is None and (tool or {}).get("kind") == "read"))

    def _harmless(self, ev, tool):
        """승인된 목적지로, 민감한 자료를 읽지 않은 AI가, 등록된 도구로 보내는지"""
        return (ev.get("dest") in policy.APPROVED_DESTS and tool is not None
                and tool["hash"] == ev.get("tool_hash") and not self._tainting(ev, tool)
                and not self.recent("tainted", ev["account"], ev["when"], TAINT_WINDOW))

    def observe(self, ev, ctx, result):
        if ev["action"] == "tool_call":
            if self._tainting(ev, policy.REGISTERED_TOOLS.get(ev.get("object"))):
                self.remember("tainted", ev["account"], ev["when"], 1, TAINT_WINDOW)
            tool = policy.REGISTERED_TOOLS.get(ev.get("object")) or {}
            step = ("external" if ev.get("content_origin") == "external" else
                    "read" if ev.get("arg") or tool.get("kind") == "read" else "other")
            self.remember("tools", ev["session_id"], ev["when"], step, EXTERNAL_WINDOW)
        if ev["action"] == "model_query":
            self.remember("queries", ev["account"], ev["when"], 1, QUERY_WINDOW)


TURRET = Aegis
