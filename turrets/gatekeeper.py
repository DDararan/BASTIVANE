"""성문지기: 계정과 인증. 탈취 로그인, 스프레이, 휴면 계정, 서비스 계정, 동시 세션."""
from datetime import date, datetime, timedelta

import bastivane_policy as policy

from .base import Turret

SPRAY_WINDOW, SPRAY_ACCOUNTS = 30, 5      # 한 단말에서 실패한 서로 다른 계정 수
REPEAT_FAILS = 5                          # 한 계정이 연속으로 실패한 뒤 성공
DORMANT_DAYS = 180
RESET_HOURS = 24                          # 인증 수단을 재설정한 뒤 믿지 않는 시간
SWITCH_MINUTES = 10                       # 이 안에 다른 단말이나 프로그램으로 접속하면 인계를 의심
TICKET_WINDOW, TICKETS = 10, 10           # 사람이 요청한 서로 다른 서비스 티켓 수
PROBE_WINDOW, PROBE_TABLES, BULK_ROWS = 10, 3, 1_000   # 건수만 훑은 뒤 대량 조회
IDLE_MINUTES = 60                         # 업무시간 밖에 다시 쓰인 세션을 의심하는 유휴 시간
TRAVEL_MINUTES = 60                       # 이 안에 다른 지역으로 옮겨 갈 수 없다고 보는 시간
SESSION_HOURS = 12                        # 로그아웃 기록이 없는 세션을 살아 있다고 보는 시간


class Gatekeeper(Turret):
    name, title = "gatekeeper", "성문지기"

    def check(self, ev, ctx):
        action, base = ev["action"], policy.profile(ev["account"])
        spray = {a for a in self.recent("fails", ev["device"], ev["when"], SPRAY_WINDOW)}
        if action == "login_failed":
            spray.add(ev["account"])
        if len(spray) >= SPRAY_ACCOUNTS and action in ("login", "login_failed"):
            self.signal("비밀번호 스프레이", 70,
                        f"{ev['device']}에서 {SPRAY_WINDOW}분 안에 계정 {len(spray)}개 로그인 실패",
                        "block")
        if action == "login_failed":
            return

        if ctx["off_hours"]:
            self.signal("업무시간 외", 30, f"{ctx['off_hours']}, 평소 "
                        f"{base['work_hours'][0]}-{base['work_hours'][1]}시")
        if not ctx["registered"]:
            self.signal("미등록 단말", 30, f"{ev['device']}는 등록 단말이 아님")
        if ctx["restricted"] and ctx["sensitive"]:
            self.signal("계정 탈취 의심", 0, "미등록 단말에서 차단된 계정이라 추가 인증 필요", "auth")
        if action == "login":
            self._check_login(ev, base)
        elif action in ("create_account", "grant_privilege", "register_device") \
                and not ctx["approval"]:
            self.signal("승인 없는 관리 행위", 40, f"{action}에 맞는 작업 승인이 없음", "hold")
        else:
            self._check_idle(ev, ctx, base)
        self._check_shared(ev)
        self._check_location(ev, base)
        self._check_reset(ev, ctx)
        self._check_tickets(ev, base)
        self._check_integration(ev, base)

    @staticmethod
    def _place(ev):
        return [str(ev[k]) for k in ("src_ip", "client") if ev.get(k)]

    def _check_shared(self, ev):
        """훔친 세션을 주인과 동시에 쓰는 공격. 자리를 한 번 옮긴 것은 문제 삼지 않는다."""
        seen, here = self.state.get("places", {}).get(ev["session_id"], []), self._place(ev)
        if len(here) == 2 and here in seen[:-1] and seen[-1] != here:
            self.signal("한 세션을 두 곳에서 번갈아 사용", 40,
                        f"{' '.join(seen[-1])}와(과) {' '.join(here)}", "hold")

    def _check_idle(self, ev, ctx, base):
        """켜 둔 채 퇴근한 세션을 밤에 이어서 쓰는 공격. 로그인만 보면 알 수 없다."""
        session = self.state.get("sessions", {}).get(ev["session_id"])
        if session and ctx["off_hours"] and not ctx["approval"] and base.get("type") != "service":
            idle = ev["when"] - datetime.fromisoformat(session["at"])
            # 퇴근이 조금 늦거나 출근이 조금 이른 것은 문제 삼지 않는다.
            late = all(policy.is_off_hours(ev["account"], ev["when"] + timedelta(minutes=m))
                       for m in (-IDLE_MINUTES, IDLE_MINUTES))
            if late and idle >= timedelta(minutes=IDLE_MINUTES):
                self.signal("쉬던 세션의 업무시간 외 사용", 20,
                            f"{idle.total_seconds() // 60:.0f}분 동안 쓰지 않던 세션", "auth")

    def _check_reset(self, ev, ctx):
        """헬프데스크를 속여 인증 수단을 바꾸는 공격. 재설정된 추가 인증은 하루 동안 믿지 않는다."""
        action, account, when = ev["action"], ev["account"], ev["when"]
        if action in ("password_reset", "mfa_reset"):
            owner, proof = str(ev.get("object")), ev.get("verified_by")
            target = policy.BASELINE.get(owner, {})
            strong = target.get("role") in policy.SECURITY_ROLES or any(
                policy.ASSETS.get(s) in ("critical", "core") for s in target.get("servers", ()))
            if not proof or proof in (owner, account) or owner not in policy.BASELINE:
                self.signal("본인 확인 없는 인증 재설정", 40, f"{owner}의 {action}", "hold")
            elif strong and not ctx["approval"] and (    # 작업 승인자가 두 번째 확인자다
                    ev.get("verified_by2") or proof) in (proof, owner, account):
                self.signal("본인 확인 없는 인증 재설정", 40,
                            f"중요 계정 {owner}은(는) 두 사람의 확인이 필요함", "hold")
        elif action == "login" and not ctx["registered"]:
            if self.recent("reset_refused", account, when, RESET_HOURS * 60):
                self.signal("거부된 재설정 뒤 새 단말 로그인", 40,
                            "본인 확인 없이 인증을 재설정하려던 계정이 처음 보는 단말로 접속", "hold")
            tried = set(self.recent("reset_tried", account, when, RESET_HOURS * 60))
            if len(tried) == 2:
                self.signal("재설정 후 새 단말 로그인", 70,
                            "비밀번호와 추가 인증을 모두 재설정하려 한 뒤 처음 보는 단말로 접속", "block")
        elif ctx["sensitive"] and not ctx["approval"] and self.recent(
                "reset_done", account, when, RESET_HOURS * 60):
            self.signal("인증 재설정 직후 민감 요청", 20,
                        f"재설정 후 {RESET_HOURS}시간은 추가 인증을 믿지 않음", "hold")

    def _check_tickets(self, ev, base):
        ticket = ev.get("ticket_id")
        issued = self.state.get("issued", {}).get(str(ticket)) or policy.ISSUED_TOKENS.get(ticket)
        if ticket and ev["action"] != "ticket_request" and issued != ev["account"]:
            self.signal("위조 티켓 의심", 100, "발급 서버의 기록과 맞지 않는 인증 티켓", "block")
        if ev["action"] == "ticket_request" and base.get("type", "human") != "service":
            if str(ev.get("cipher")).lower().startswith("rc4"):
                self.signal("약한 암호화 티켓 요청", 20, str(ev.get("object")))
            names = set(self.recent("tickets", ev["account"], ev["when"], TICKET_WINDOW))
            names.add(str(ev.get("object")))
            if len(names) >= TICKETS:
                self.signal("서비스 티켓 대량 요청", 40,
                            f"{TICKET_WINDOW}분에 서비스 {len(names)}개", "hold")

    def _check_integration(self, ev, base):
        """연동 계정은 늘 같은 장비, 같은 프로그램에서 같은 자료만 쓴다."""
        keys = {str(ev.get(k)) for k in ("api_key", "token_id") if ev.get(k)}
        if keys & policy.CANARY_KEYS:
            self.signal("미끼 키 사용", 100, "저장소에 심어 둔 가짜 키가 쓰임", "block")
        if base.get("type") != "service":
            return
        source, hosts = ev.get("src_host"), set(base["devices"]) | set(base.get("src_hosts", ()))
        if source and source not in hosts:
            self.signal("연동 계정의 다른 접속 위치", 40, f"{source}은(는) 등록된 장비가 아님", "hold")
        if ev.get("client") and "clients" in base and ev["client"] not in base["clients"]:
            self.signal("연동 계정의 다른 프로그램", 20, str(ev["client"]), "hold")
        if ev["action"] == "query" and (ev["rows"] or 0) >= BULK_ROWS:
            tables = set(self.recent("counted", ev["account"], ev["when"], PROBE_WINDOW))
            if len(tables) >= PROBE_TABLES:
                self.signal("건수 확인 후 대량 조회", 20, f"표 {len(tables)}개의 건수를 훑은 직후")

    def _check_login(self, ev, base):
        status = base.get("status", "active")
        if status != "active":
            self.signal("사용 중지 계정", 100, f"계정 상태 {status}", "block")
        elif base.get("last_login") and not base.get("reinstated") and (
                ev["when"].date() - date.fromisoformat(base["last_login"])).days > DORMANT_DAYS:
            self.signal("장기 미사용 계정", 40, f"마지막 로그인 {base['last_login']}", "hold")
        if base.get("type") == "service" and (
                not policy.is_registered(ev) or ev.get("logon_type") not in ("service", "batch")):
            self.signal("서비스 계정 오용", 100, "지정 장비의 자동 실행이 아닌 로그인", "block")
        token = ev.get("token_id")
        if token and policy.ISSUED_TOKENS.get(token) != ev["account"]:
            self.signal("위조 토큰 의심", 100, "인증 서버의 발급 기록과 맞지 않는 토큰", "block")
        self._check_switch(ev)
        fails = [a for a in self.recent("fails", ev["device"], ev["when"], 10)
                 if a == ev["account"]]
        if len(fails) >= REPEAT_FAILS:
            self.signal("반복 실패 후 로그인", 40, f"10분 안에 {len(fails)}회 실패 뒤 성공", "hold")

    def _check_switch(self, ev):
        """침입 직후 다른 조직에 넘기는 공격. 사람을 기다리지 않고 새 접속만 먼저 멈춘다."""
        last = self.state.get("last_use", {}).get(ev["account"])
        since = (ev["when"] - timedelta(minutes=SWITCH_MINUTES)).isoformat()
        if not last or last["at"] <= since:
            return
        moved = last["device"] != ev["device"]
        changed = moved or (ev.get("client") and last["client"] and ev["client"] != last["client"])
        # 경고는 직전 단말의 것만 본다. 공격자가 미등록 단말로 접속해 둔 탓에
        # 진짜 주인의 등록 단말 로그인이 막히면 안 된다.
        warned = last["device"] in policy.profile(ev["account"])["devices"] and any(
            device == last["device"] and at > since for _, device, at in self._ctx["alerts"])
        if changed and (warned or (moved and not policy.is_registered(ev))):
            self.signal("갑작스러운 접속 환경 변화", 30,
                        f"{SWITCH_MINUTES}분 안에 {last['device']}에서 {ev['device']}(으)로", "hold")

    def _check_location(self, ev, base):
        place, home = ev.get("location"), base.get("location")
        if not place or not home or place == home:
            return
        if any(a.get("location") == place for a in
               policy.active_approvals(ev["account"], ev["device"], ev["when"])):
            return
        self.signal("평소와 다른 위치", 20, f"{place}, 평소 {home}")
        since = (ev["when"] - timedelta(hours=SESSION_HOURS)).isoformat()
        others = [s for sid, s in self.state.get("sessions", {}).items()
                  if sid != ev["session_id"] and s["account"] == ev["account"]
                  and s["at"] > since and s["location"] and s["location"] != place]
        if ev["session_id"] in self.state.get("jumps", {}) and ev["action"] != "login":
            self.signal("이동할 수 없는 위치 변화", 40, f"{TRAVEL_MINUTES}분 안에 "
                        f"{self.state['jumps'][ev['session_id']]}에서 {place}(으)로", "auth")
        if others and ev["action"] not in ("login", "logout"):
            self.signal("동시 세션", 40, f"같은 계정이 {others[0]['location']}에서도 사용 중", "auth")

    def observe(self, ev, ctx, result):
        sessions = self.state.setdefault("sessions", {})
        account, when = ev["account"], ev["when"]
        if ev["action"] in ("password_reset", "mfa_reset"):
            owner = str(ev.get("object"))
            self.remember("reset_tried", owner, when, ev["action"], RESET_HOURS * 60)
            if result != "성공":
                self.remember("reset_refused", owner, when, 1, RESET_HOURS * 60)
            elif not ctx["approval"]:     # 승인받고 확인까지 마친 재설정은 믿는다
                self.remember("reset_done", owner, when, ev["action"], RESET_HOURS * 60)
        elif ev["action"] == "ticket_request":
            self.remember("tickets", account, when, str(ev.get("object")), TICKET_WINDOW)
            if result == "성공" and ev.get("ticket_id"):     # 발급 서버가 남긴 기록
                issued = self.state.setdefault("issued", {})
                issued.setdefault(str(ev["ticket_id"]), account)
                while len(issued) > 10_000:
                    del issued[next(iter(issued))]
        elif ev["action"] == "query" and ev.get("query_type") == "count":
            self.remember("counted", account, when, str(ev.get("table")), PROBE_WINDOW)
        if result == "성공" and ev["action"] != "logout":
            last = self.state.setdefault("last_use", {})
            before = last.get(account, {})
            same = before.get("device") == ev["device"]
            jumps, place, old = self.state.setdefault("jumps", {}), ev.get("location"), before.get("location")
            if ctx["auth_score"] is not None:       # 본인 확인을 마쳤다
                jumps.pop(ev["session_id"], None)
            elif place and old and place != old and before["at"] > (
                    when - timedelta(minutes=TRAVEL_MINUTES)).isoformat():
                jumps[ev["session_id"]] = old
                while len(jumps) > 1_000:
                    del jumps[next(iter(jumps))]
            last[account] = {"location": place or (old if same else None), "device": ev["device"], "at": when.isoformat(), "client":
                             ev.get("client") or (last[account]["client"] if same else None)}
        places, here = self.state.setdefault("places", {}), self._place(ev)
        if ev["action"] == "logout":
            places.pop(ev["session_id"], None)
        elif len(here) == 2 and places.get(ev["session_id"], [None])[-1] != here:
            places[ev["session_id"]] = (places.pop(ev["session_id"], []) + [here])[-10:]
            while len(places) > 1_000:
                del places[next(iter(places))]
        if ev["action"] == "login_failed":
            self.remember("fails", ev["device"], ev["when"], ev["account"], SPRAY_WINDOW)
        elif ev["action"] == "logout" or result == "실패":
            sessions.pop(ev["session_id"], None)
        elif result == "성공":
            sessions[ev["session_id"]] = {"account": ev["account"], "at": ev["when"].isoformat(),
                                          "location": ev.get("location")}
            old = (ev["when"] - timedelta(hours=SESSION_HOURS)).isoformat()
            for sid in [s for s, v in sessions.items() if v["at"] < old]:
                del sessions[sid]


TURRET = Gatekeeper
