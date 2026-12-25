"""파수꾼: 오래 걸리거나 여러 계정, 단말에 흩어진 공격. 하나씩 보면 정상인 것을 모아서 본다."""
from datetime import date, timedelta
from statistics import median

import bastivane_policy as policy

from .base import Turret

DAY, WEEK = 24 * 60, 7 * 24 * 60
SLOW = 14 * DAY                           # 느린 행동을 모아 보는 시간. 주말이 끼어도 열흘치 업무일이 남는다
SLOW_SPRAY_ACCOUNTS = 5                   # 하루 동안 한 단말에서 실패한 계정 수
SPREAD_DEVICES = 5                        # 하루 동안 한 계정에 실패한 단말 수
SHARED_ACCOUNTS, SHARED_ROWS = 3, 2_000   # 하루 동안 한 단말을 쓴 계정 수, 조회 합계
SLOW_SERVERS = 10                         # 14일 동안 업무와 무관하게 접속한 서버 수
SLOW_GRADES = 10                          # 14일 동안 담당이 아닌 등급 고객 조회 횟수
DEST_SENDS = 10                           # 7일 동안 같은 목적지로 보낸 횟수
RAMP_WEEKS, RAMP_STEP, RAMP_TOTAL = 4, 1.2, 3   # 매주 20% 이상 늘어 처음의 3배
RAMP_ROWS = 500
RAMP_DAYS = 5                             # 조회한 날 기준으로 닷새 연속 같은 비율로 늘어난 경우
PEERS, PEER_RATIO, PEER_ROWS, PEER_DAYS = 2, 3, 50, 5   # 비교할 동료 수, 배수, 최소 건수, 지속 일수
NEW_HOURS = 24                            # 새 계정과 새 단말을 믿지 않는 시간
ALERTS, ALERT_WINDOW = 20, 10


class Sentinel(Turret):
    name, title = "sentinel", "파수꾼"

    def check(self, ev, ctx):
        action, account, device, when = ev["action"], ev["account"], ev["device"], ev["when"]
        if action == "login":
            self._check_login(ev)
        if action in ("login", "login_failed", "logout"):
            return
        base = policy.profile(account)
        if ctx["sensitive"]:
            self._check_new(ev, base)
            if len(self.recent("alerts", "all", when, ALERT_WINDOW)) >= ALERTS:
                self.signal("경보 급증 중의 민감 요청", 10, f"{ALERT_WINDOW}분에 경보 {ALERTS}건 이상")
        rows = ev["rows"] or 0
        if action == "query" and rows:
            used = self.recent("device_reads", device, when, DAY)
            accounts = {a for a, _ in used} | {account}
            total = sum(n for _, n in used) + rows
            if len(accounts) >= SHARED_ACCOUNTS and total > SHARED_ROWS:
                self.signal("한 단말의 여러 계정 조회", 40,
                            f"하루 동안 계정 {len(accounts)}개로 {total:,}건", "hold")
            self._check_ramp(ev, rows)
            self._check_peers(ev, rows)
        if ctx["approval"]:
            if policy.is_export(ev) and ev.get("dest"):
                count = len(self.recent("sends", f"{account}|{ev['dest']}", when, WEEK)) + 1
                if count >= DEST_SENDS:
                    self.signal("같은 목적지로 반복 반출", 20, f"7일에 {count}회", "auth")
            return
        if action == "remote_access" and ev["target"] not in base["servers"]:
            servers = set(self.recent("servers", account, when, SLOW)) | {ev["target"]}
            if len(servers) >= SLOW_SERVERS:
                self.signal("느린 내부 탐색", 40, f"14일에 무관한 서버 {len(servers)}대", "hold")
        if action == "query" and self._outside_grade(ev, base):
            count = len(self.recent("grades", account, when, SLOW)) + 1
            if count >= SLOW_GRADES:
                self.signal("장기 선별 조회", 40, f"14일에 담당이 아닌 고객 {count}회", "hold")

    @staticmethod
    def _outside_grade(ev, base):
        return bool(ev.get("grade")) and ev["grade"] not in base.get("grades", ())

    def _check_login(self, ev):
        when = ev["when"]
        failed = set(self.recent("device_fails", ev["device"], when, DAY))
        if len(failed) >= SLOW_SPRAY_ACCOUNTS:
            self.signal("느린 비밀번호 스프레이", 70, f"하루 동안 이 단말에서 계정 {len(failed)}개 실패",
                        "block")
        devices = set(self.recent("account_fails", ev["account"], when, DAY)) - {ev["device"]}
        if len(devices) >= SPREAD_DEVICES and not policy.is_registered(ev):
            self.signal("분산 비밀번호 대입", 70, f"하루에 단말 {len(devices)}대에서 실패", "block")
        token, owner = ev.get("token_id"), self.state.get("tokens", {})
        if token and owner.get(token, ev["device"]) != ev["device"]:
            self.signal("토큰 재사용", 100, "다른 단말에서 쓰인 토큰", "block")

    def _check_new(self, ev, base):
        limit = ev["when"] - timedelta(hours=NEW_HOURS)
        made = {"계정": base.get("created_at"),
                "단말": base.get("device_since", {}).get(ev["device"])}
        for kind, at in made.items():
            if at and at > limit.isoformat():
                self.signal(f"새 {kind}의 민감 요청", 40, f"{at}에 등록, {NEW_HOURS}시간 미만", "hold")

    def _check_ramp(self, ev, rows):
        """조금씩 늘려 평소 기준을 바꾸려는 조회. 한 번의 급증은 여기서 보지 않는다."""
        weeks = dict(self.state.get("weeks", {}).get(ev["account"], {}))
        this = self._week(ev["when"].date())
        weeks[str(this)] = weeks.get(str(this), 0) + rows
        series = [weeks.get(str(this - i), 0) for i in range(RAMP_WEEKS - 1, -1, -1)]
        today = ev["when"].date().isoformat()
        days = {d: t[ev["account"]] for d, t in self.state.get("daily", {}).items()
                if ev["account"] in t and d <= today}
        days[today] = days.get(today, 0) + rows
        daily = [days[d] for d in sorted(days)][-RAMP_DAYS:]
        for label, size, values in (("4주", RAMP_WEEKS, series), (f"{RAMP_DAYS}일", RAMP_DAYS, daily)):
            if len(values) == size and values[0] and values[-1] >= max(
                    RAMP_ROWS, RAMP_TOTAL * values[0]) and all(
                    b >= RAMP_STEP * a for a, b in zip(values, values[1:])):
                self.signal("조회량의 지속적 증가", 40,
                            f"최근 {label} " + " → ".join(f"{n:,}" for n in values) + "건", "auth")
                return

    def _check_peers(self, ev, rows):
        """같은 업무의 동료보다 계속 많이 보는 계정. 하루만 많은 것은 문제 삼지 않는다."""
        account, role = ev["account"], policy.profile(ev["account"]).get("role")
        if not role:
            return
        today, days = ev["when"].date().isoformat(), 0
        for day, table in self.state.get("daily", {}).items():
            mine = table.get(account, 0) + (rows if day == today else 0)
            peers = [n for a, n in table.items()
                     if a != account and policy.BASELINE.get(a, {}).get("role") == role]
            days += (len(peers) >= PEERS and mine >= PEER_ROWS and mine >= PEER_RATIO * median(peers))
        if days >= PEER_DAYS:
            self.signal("동료보다 많은 조회 지속", 20, f"최근 2주 중 {days}일 동안 동료의 {PEER_RATIO}배 이상")

    @staticmethod
    def _week(day):
        return (day - date(2024, 1, 1)).days // 7

    def observe(self, ev, ctx, result):
        action, account, device, when = ev["action"], ev["account"], ev["device"], ev["when"]
        if action == "login_failed":
            self.remember("device_fails", device, when, account, DAY)
            self.remember("account_fails", account, when, device, DAY)
            return
        if result == "보류" or (result == "실패" and action != "logout"):
            self.remember("alerts", "all", when, 1, ALERT_WINDOW)
        base = policy.profile(account)
        if action == "remote_access" and ev["target"] not in base["servers"] \
                and not ctx["approval"]:
            self.remember("servers", account, when, ev["target"], SLOW)   # 막힌 시도도 센다
        if result != "성공":
            return
        if action == "login" and ev.get("token_id"):
            self.state.setdefault("tokens", {}).setdefault(ev["token_id"], device)
        elif action == "query" and ev["rows"]:
            self.remember("device_reads", device, when, [account, ev["rows"]], DAY)
            if self._outside_grade(ev, base) and not ctx["approval"]:
                self.remember("grades", account, when, 1, SLOW)
            daily = self.state.setdefault("daily", {})
            table = daily.setdefault(when.date().isoformat(), {})
            table[account] = table.get(account, 0) + ev["rows"]
            for old in [d for d in daily if d < (when.date() - timedelta(days=14)).isoformat()]:
                del daily[old]
            weeks = self.state.setdefault("weeks", {}).setdefault(account, {})
            this = self._week(when.date())
            weeks[str(this)] = weeks.get(str(this), 0) + ev["rows"]
            for old in [w for w in weeks if int(w) < this - RAMP_WEEKS]:
                del weeks[old]
        elif policy.is_export(ev) and ev.get("dest"):
            self.remember("sends", f"{account}|{ev['dest']}", when, 1, WEEK)


TURRET = Sentinel
