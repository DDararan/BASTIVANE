"""BASTIVANE(바스티베인) - 지휘관. 포탑들의 신호를 모아 맥락을 판단한다.

지금은 규칙으로 모의한 판단이며, 외부 모델(sLLM)을 붙이면 그 답을 위험에 더한다.
모델은 위험을 올릴 수만 있다. 포탑의 신호와 규칙의 결론을 낮추거나 지울 수 없다.
"""
WARN_SCORE = 40
BLOCK_SCORE = 70

WARN_ACTIONS = ["경고", "추가 인증 요구", "감시 강화"]
HOLD_ACTIONS = ["요청 보류"] + WARN_ACTIONS
HOLD_APPROVAL_ACTIONS = ["요청 보류", "경고", "작업 승인 필요", "감시 강화"]
HOLD_CHECK_ACTIONS = ["요청 보류", "경고", "기록 확인 필요", "담당자 알림"]

COMBINED_TURRETS, COMBINED_POINTS = 3, 20
CHAIN_STAGES, CHAIN_POINTS = 3, 20
STAGES = {"list_privileges": "탐색", "remote_access": "이동", "query": "수집",
          "archive": "준비", "file_copy": "준비"}

ANOMALY = "맥락 이상"       # 규칙에 없는 이상 징후를 모델이 알릴 때 쓰는 요인
ADVICE = {"auth": "추가 인증", "hold": "보류", "block": "차단"}


def _clean(text):
    return "".join(c if c.isprintable() else "?" for c in text[:200])


def check_model_answer(answer, known):
    """모델 답의 형식을 검사. 하나라도 어긋나면 답 전체를 버린다(ValueError)."""
    if not isinstance(answer, (list, tuple)):
        raise ValueError("목록이 아님")
    for item in answer:
        if not isinstance(item, (list, tuple)) or len(item) != 3:
            raise ValueError("항목 형식이 다름")
        factor, points, reason = item
        if not isinstance(factor, str) or factor not in known | {ANOMALY}:
            raise ValueError("신호에 없는 위험 요인")
        if type(points) is not int or not 0 <= points <= 100:
            raise ValueError("점수가 0-100의 정수가 아님")
        if not isinstance(reason, str):
            raise ValueError("이유가 문자열이 아님")
    return answer


class Commander:
    name, title = "commander", "지휘관"

    def __init__(self, model=None):
        self.model = model
        self.factors = {}      # session_id -> {요인: 점수}
        self.sources = {}      # session_id -> 신호를 올린 포탑
        self.stages = {}       # session_id -> 진행된 공격 단계

    def score(self, sid):
        return sum(self.factors.get(sid, {}).values())

    def dump(self):
        return {"factors": self.factors, "sources": self.sources, "stages": self.stages}

    def load(self, state):
        self.factors = state["factors"]
        self.sources = state.get("sources", {})
        self.stages = state.get("stages", {})

    def _own(self, factor, points, reason, advice=None, neutral=False):
        return {"turret": self.name, "factor": factor, "points": points, "reason": reason,
                "advice": advice, "neutral": neutral}

    def judge(self, ev, ctx, signals, missing):
        """(판정, 추가된 요인, 권고 이유, 대응, 당사자 책임의 보류인지)"""
        sid, signals = ev["session_id"], list(signals)
        if not ctx["known_action"] and not ctx["approval"]:   # 이름을 몰라도 그 행위가 승인됐으면 허용
            signals.append(self._own("목록에 없는 행위", 40, ev["action"], "hold"))
        if ctx["pending"] and ctx["sensitive"] and not ctx["approval"]:
            signals.append(self._own("보류 중 재시도", 30, "승인이나 인증 없이 민감 요청을 다시 시도함"))
        if missing and (ctx["sensitive"] or ctx["money"]):
            signals.append(self._own("포탑 응답 없음", 0, ", ".join(missing), "hold", True))
        signals += self._combine(sid, ev, signals)
        signals += self._ask_model(ev, ctx, signals)

        seen, added = self.factors.setdefault(sid, {}), []
        for s in signals:   # 같은 요인은 세션당 한 번, 더 높은 점수로 반영
            extra = s["points"] - seen.get(s["factor"], 0)
            if extra > 0:
                seen[s["factor"]] = s["points"]
                added.append({"turret": s["turret"], "factor": s["factor"], "points": extra,
                              "reason": s["reason"]})
        score = self.score(sid)
        advised = [s for s in signals if s["advice"]]
        policy = [f"{s['factor']} ({ADVICE[s['advice']]} 권고: {s['reason']})" for s in advised]

        def wants(advice, neutral):
            return any(s["advice"] == advice and s["neutral"] == neutral for s in advised)
        if score >= BLOCK_SCORE or wants("block", False) or wants("block", True):
            return "BLOCK", added, policy, [], True
        authed = ctx["auth_score"] is not None and score <= ctx["auth_score"]
        unproven = not authed and (
            wants("auth", False) or (ctx["sensitive"] and score >= WARN_SCORE))
        if wants("hold", False):
            return "HOLD", added, policy, HOLD_APPROVAL_ACTIONS, True
        if wants("hold", True):
            return "HOLD", added, policy, HOLD_CHECK_ACTIONS, unproven
        if unproven or (wants("auth", True) and not authed):
            return "HOLD", added, policy, HOLD_ACTIONS, unproven
        if score >= WARN_SCORE:
            return "WARN", added, policy, WARN_ACTIONS, False
        return "ALLOW", added, policy, [], False

    def _combine(self, sid, ev, signals):
        """따로 보면 약한 신호라도 여러 영역에서 나오거나 공격 순서대로 이어지면 더 위험하다."""
        found = []
        scored = {s["turret"] for s in signals if s["points"] and s["turret"] != self.name}
        sources = sorted(set(self.sources.get(sid, [])) | scored)
        if scored:
            self.sources[sid] = sources
        if len(sources) >= COMBINED_TURRETS:
            found.append(self._own("여러 영역의 이상 신호", COMBINED_POINTS,
                                   f"포탑 {len(sources)}개가 같은 세션에서 신호를 올림"))
        stage = STAGES.get(ev["action"])
        if stage and (stage == "탐색" or scored):
            self.stages[sid] = sorted(set(self.stages.get(sid, [])) | {stage})
        if len(self.stages.get(sid, [])) >= CHAIN_STAGES:
            found.append(self._own("공격 순서 진행", CHAIN_POINTS,
                                   " / ".join(self.stages[sid]) + " 단계가 한 세션에서 이어짐"))
        return found

    def _ask_model(self, ev, ctx, signals):
        if self.model is None:
            return []
        # detail은 공격자가 문구를 심을 수 있어 넘기지 않는다.
        event = {k: v for k, v in ev.items() if k != "detail"}
        context = {**ctx, "signals": [dict(s) for s in signals]}
        try:
            answer = check_model_answer(self.model.assess(event, context),
                                        {s["factor"] for s in signals})
        except Exception as e:  # 모델이 어떻게 고장 나도 규칙 판정은 계속한다.
            if not ctx["sensitive"]:
                return []
            return [self._own("모델 응답 없음", 0, type(e).__name__, "auth", True)]
        return [self._own(factor, points, _clean(reason)) for factor, points, reason in answer]
