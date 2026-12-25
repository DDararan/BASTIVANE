"""BASTIVANE(바스티베인) 포탑 공통 규약.

포탑은 차단하지 않는다. 이벤트를 보고 신호만 올리며, 판단과 집행은 요새가 한다.

    inspect(ev, ctx)          요청을 허용하기 전에 불린다. 신호 목록을 반환한다.
    observe(ev, ctx, result)  최종 결과("성공", "보류", "실패")를 알려 준다.
    self.state                JSON으로 저장할 수 있는 dict. 요새가 보관했다가
                              포탑이 다시 살아날 때 돌려준다.

ev : 표준화된 이벤트. when(판단 기준 시각), claimed(적힌 시각)는 datetime
ctx: approval(일치하는 승인), critical, sensitive, known_action, registered, off_hours,
     restricted, pending, auth_score, order_gap(기록 누락 여부), time_problem(시각 이상 이유),
     event_reused, money, silent_since(보안 제품의 보고가 끊긴 시각),
     alerts(같은 계정이나 단말에 24시간 안에 나온 모든 포탑의 경고: [포탑, 단말, 시각])

신호: {"turret", "factor"(위험 요인), "points"(점수), "reason"(근거),
       "account", "session", "advice", "neutral"}
  advice  None   점수만 더한다
          auth   추가 인증 전까지 보류 권고
          hold   추가 인증으로도 풀지 말 것을 권고
          block  즉시 차단 권고
  neutral True면 당사자 책임이 아닐 수 있는 보류(시계 고장, 기록 누락 등)
"""
from datetime import datetime, timedelta


class Turret:
    name = ""
    title = ""

    def __init__(self, state=None):
        self.state = state if state is not None else {}
        self._signals = []

    # 포탑이 구현할 부분
    def check(self, ev, ctx):
        """self.signal(...)로 신호를 올린다."""

    def observe(self, ev, ctx, result):
        """필요하면 결과를 상태에 반영한다."""

    # 공통 도구
    def inspect(self, ev, ctx):
        self._signals, self._ev, self._ctx = [], ev, ctx
        self.check(ev, ctx)
        return self._signals

    def signal(self, factor, points, reason, advice=None, neutral=False):
        self._signals.append({
            "turret": self.name, "factor": factor, "points": points, "reason": reason,
            "account": self._ev["account"], "session": self._ev["session_id"],
            "advice": advice, "neutral": neutral})

    def recent(self, group, key, when, minutes):
        """최근 기록의 값 목록. 시각을 과거로 꾸며도 빠지지 않도록 이후 기록도 포함한다."""
        since = (when - timedelta(minutes=minutes)).isoformat()
        return [v for t, v in self.state.get(group, {}).get(key, []) if t > since]

    def remember(self, group, key, when, value, minutes):
        """기록을 추가하고 창을 벗어난 것은 지운다."""
        table = self.state.setdefault(group, {})
        since = (when - timedelta(minutes=minutes)).isoformat()
        table[key] = [r for r in table.get(key, []) if r[0] > since] + [[when.isoformat(), value]]


def decode(ev):
    """JSON으로 받은 이벤트의 시각을 되돌린다."""
    return {**ev, "when": datetime.fromisoformat(ev["when"]),
            "claimed": datetime.fromisoformat(ev["claimed"])}
