"""기록관: 방어 자체의 보호. 로그 삭제, 탐지 규칙 변경, 기록 조작, 경계값 탐색."""
import re

import bastivane_policy as policy

from .base import Turret

PROBE_WINDOW, PROBES = 10, 5              # 상한의 90~110% 요청 횟수

DATA_MOVES = ("file_copy", "archive", "net_connect", "repo_clone", "log_export")
SECURITY_SERVICE = re.compile(r"log[-_ ]?(forward|ship|collect)|filebeat|winlogbeat|fluent|nxlog|edr|(^|[_\W])av([_\W]|$)|antivirus|agent|defend|siem|audit|syslog|bastivane", re.I)

WEAKENS = re.compile(r"차단|거부|제외|예외|중지|끄기|block|deny|drop|exclude|disable|\boff\b", re.I)

# 지우지 않고 덮어쓰거나 비워도 같은 피해가 난다. 행위 이름이 아니라 대상 파일을 본다.
LOG_FILE = re.compile(r"/var/(log|adm)/|/winevt/|\.evtx$|/(secure|wtmp|btmp|utmp|lastlog|messages|syslog"
                      r"|auth\.log|audit\.log|\.bash_history)$", re.I)
LOG_COMMAND = re.compile(r"\bwevtutil\s+(cl|clear-log)\b|\bclear-eventlog\b|\bhistory\s+-c\b"
                         r"|(>|\b(rm|shred|truncate|unlink|sed\s+-i)\b).*(/var/(log|adm)/|\.evtx\b|wtmp|btmp)", re.I)


class Chronicler(Turret):
    name, title = "chronicler", "기록관"

    def check(self, ev, ctx):
        action = ev["action"]
        if action in ("delete_log", "disable_agent", "change_rule", "add_exception") \
                and not ctx["approval"]:
            self.signal("방어 무력화 시도", 100, f"승인 없는 {action}", "block")
        name = str(ev.get("object"))
        path = policy.plain_path(name)
        if not ctx["approval"] and (action in ("file_write", "file_copy") and LOG_FILE.search(path)
                                    or action == "run_command" and LOG_COMMAND.search(path)):
            emptied = action == "run_command" or ev["bytes"] == 0
            self.signal("로그 파일 변경", 70 if emptied else 40, path, "block" if emptied else "hold")
        if action in ("change_firewall", "change_rule", "add_exception") \
                and not (ctx["approval"] or {}).get("approver2") \
                and WEAKENS.search(f"{name} {ev.get('after')}") \
                and SECURITY_SERVICE.search(f"{name} {ev.get('after')}"):
            self.signal("보안 제품을 막는 규칙", 70, f"{name}. 두 사람의 승인이 필요함", "block")
        if action == "driver_load" and (
                not ctx["approval"] or ev.get("file_hash") not in policy.APPROVED_HASHES):
            self.signal("승인되지 않은 드라이버", 100, f"{name}. 서명이 있어도 믿지 않음", "block")
        elif action == "boot_config" and not ctx["approval"]:
            self.signal("부팅 설정 변경", 100, str(ev.get("after")), "block")
        elif action == "service_stop" and not ctx["approval"]:
            if SECURITY_SERVICE.search(name):
                self.signal("방어 무력화 시도", 100, f"보안 서비스 {name} 중지", "block")
            else:
                self.signal("승인 없는 서비스 중지", 20, name)
        # 아래는 기록 장애일 수도 있으므로 계정의 책임으로 세지 않는다.
        moving = ctx["sensitive"] or (action in DATA_MOVES and not ctx["approval"])
        if ctx["time_problem"] and moving:
            self.signal("시각 이상", 0, ctx["time_problem"], "hold", neutral=True)
        if ctx["order_gap"] and moving:
            self.signal("기록 누락", 0, "앞선 기록이 도착하지 않음", "auth", neutral=True)
        if ctx["silent_since"] and ctx["sensitive"]:
            self.signal("보안 제품의 보고 중단", 0, f"{ev['device']}에서 {ctx['silent_since'][5:16]} "
                        "이후 생존 신호 없음", "hold", neutral=True)
        if ctx["event_reused"]:
            self.signal("기록 번호 재사용", 0, f"{ev.get('event_id')}의 내용이 이전과 다름",
                        "hold", neutral=True)
        if self._near_limit(ev, ctx):
            count = len(self.recent("probes", ev["account"], ev["when"], PROBE_WINDOW)) + 1
            if count >= PROBES:
                self.signal("탐지 기준 탐색", 20,
                            f"{PROBE_WINDOW}분에 한도 근처 요청 {count}회", "hold")

    @staticmethod
    def _near_limit(ev, ctx):
        limit = (ctx["approval"] or policy.profile(ev["account"]))["max_rows"]
        return ev["action"] == "query" and 0.9 * limit <= (ev["rows"] or 0) <= 1.1 * limit

    def observe(self, ev, ctx, result):
        if self._near_limit(ev, ctx):
            self.remember("probes", ev["account"], ev["when"], 1, PROBE_WINDOW)


TURRET = Chronicler
