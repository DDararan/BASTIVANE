"""금고지기: 자료 조회와 반출. 승인, 누적 한도, 선별 조회, 반출 채널, 미끼, 대량 변경."""
import re
from datetime import date, timedelta

import bastivane_policy as policy

from .base import Turret

LONG_TERM_LIMITS = [(7, 2_000), (30, 3_000)]   # 승인 없는 고객정보 조회: (일수, 건수)
TOTAL_DAILY_LIMIT = 2_000                      # 승인 없는 조회의 모든 계정 하루 합계
GRADE_WINDOW, GRADE_QUERIES = 60, 6            # 담당이 아닌 등급 고객의 조회 횟수
CAPTURE_WINDOW, CAPTURES = 10, 11
BLANK_REASONS = 10                             # 하루에 사유 없이 조회한 횟수
SURGE_RATIO, SURGE_ROWS, SURGE_DAYS = 3, 100, 3
CHANGE_FILES = 21                              # 1분 안에 암호화된 형태로 바뀐 파일 수
DAY, WEEK = 24 * 60, 7 * 24 * 60
NO_CASES, NO_CASE_RATIO, SHARED_CUSTOMER = 10, 0.3, 3   # 접수 없는 조회의 하루 횟수, 비율, 상담원 수
CLONES, SLOW_CLONES, NEW_HIRE_DAYS = 5, 6, 30   # 담당이 아닌 저장소 복제 수(하루, 14일), 신규 입사자로 보는 기간
DISK_IMAGE = re.compile(r"\.(vmdk|vhdx?|avhdx?|qcow2?|vdi)$", re.I)
SEQUENTIAL, SEQUENCE_WINDOW = 4, 10       # 접수 없이 이어서 조회한 고객 번호 수
BULK_NO_CASE = 100                        # 접수 번호를 쓰는 상담원이 접수 없이 한 번에 조회한 건수
HANDLED_WINDOW = 60                       # 민감 자료를 다룬 계정의 외부 연결을 의심하는 시간
CARRIES = ("file_write", "file_copy", "archive")
BACKUP_WINDOW = 60                        # 백업 설정을 바꾼 뒤 디스크 압축을 의심하는 시간


class Vaultkeeper(Turret):
    name, title = "vaultkeeper", "금고지기"

    def check(self, ev, ctx):
        action, rows = ev["action"], ev["rows"] or 0
        if action in ("logout", "login_failed", "login") and not ctx["critical"]:
            return
        if ev["session_id"] in self.state.get("canary", []):
            self.signal("미끼 고객정보 열람", 100, "직전에 존재하지 않는 고객의 정보를 조회함", "block")
        if policy.is_export(ev):
            self._check_export(ev, ctx, rows)
        elif ctx["critical"] and not ctx["approval"] and ctx["known_action"] \
                and not policy.ACTIONS.get(action, {}).get("approval"):
            self._check_access(ev)
        if rows and not policy.is_export(ev):
            self._check_limit(ev, ctx, rows)
        if action == "query":
            self._check_query(ev, ctx, rows)
            self._check_case(ev, ctx)
            self._check_browse(ev, ctx, rows)
        self._check_files(ev, ctx)
        self._check_source(ev, ctx)
        self._check_backup(ev, ctx)
        self._check_leak(ev, ctx)

    @staticmethod
    def _allowed_dest(ev, ctx):
        """승인된 목적지이거나, 이 행위의 승인이 있고 등록된 서버로 가는지"""
        dest, approval = str(ev.get("dest")), ctx["approval"]
        host = policy.plain_path(dest).split(":")[0].split("/")[0].upper()
        return (dest in policy.APPROVED_DESTS or host == ev["target"]
                or bool(approval) and (dest in approval.get("dests", ()) or host in policy.ASSETS))

    def _check_leak(self, ev, ctx):
        """수법이 아니라 내용과 목적지를 본다."""
        action, approval, dest = ev["action"], ctx["approval"], ev.get("dest")
        base = policy.profile(ev["account"])
        name = policy.plain_path(ev.get("object"))
        secret = policy.sensitive_content(ev) or (action in CARRIES and bool(self.recent(
            "sensitive_files", name, ev["when"], WEEK)))
        if policy.is_export(ev):
            return                          # 반출은 승인과 건수로 따로 판단한다
        if dest and secret and not self._allowed_dest(ev, ctx):
            self.signal("민감 정보를 승인되지 않은 곳으로 전송", 40, f"{name} → {dest}", "hold")
        elif action == "net_connect" and not approval and dest not in policy.APPROVED_DESTS:
            if base.get("type") == "service":
                self.signal("자동 실행 계정의 승인되지 않은 연결", 40, f"목적지 {dest}", "hold")
            elif self.recent("handled", ev["account"], ev["when"], HANDLED_WINDOW):
                self.signal("민감 자료를 다룬 뒤 외부 연결", 40, f"목적지 {dest}", "hold")
        if action in CARRIES and not approval and policy.sensitive_content(ev):
            self.signal("승인 없는 민감 정보 저장", 40, f"{name} ({ev['contains']})", "hold")
        if policy.sensitive_content(ev, "output_contains") and not (approval or {}).get("max_rows"):
            self.signal("모델 답변의 민감 정보", 40, f"{ev['output_contains']}. 고객정보 조회 승인 없음", "hold")
        if action == "query" and base.get("type") == "customer" and not approval:
            others = [p for p in self._people(ev) if not self._own(ev, p)]
            if others:
                self.signal("본인이 아닌 고객 자료 조회", 40, ", ".join(others[:3]), "hold")

    @staticmethod
    def _own(ev, person):
        """고객 번호와 계정의 이름 규칙이 같을 때만 다른 사람이라고 단정한다."""
        account = ev["account"].lower()
        person = person.lower()
        if person == account or re.match(re.escape(account) + r"(?!\d)", person):
            return True
        kind = re.match(r"[a-z]+", account)
        return person != str(ev.get("customer")).lower() and not (
            kind and re.match(kind[0] + r"\d", person))

    @staticmethod
    def _no_case(ev):
        """상담 접수 기록이 없는 조회인지. 접수 번호를 쓰지 않는 화면이면 None"""
        if "case_id" not in ev:
            return None
        case = ev["case_id"]
        if not case:
            return True
        return bool(policy.CASES) and not Vaultkeeper._matches(ev)

    @staticmethod
    def _matches(ev):
        """접수된 고객만 조회했는지. 고객은 customer나 record_ids에 적힌다."""
        people = set(Vaultkeeper._people(ev))
        return people == {policy.CASES.get(ev["case_id"])}

    @staticmethod
    def _people(ev):
        listed = ev.get("record_ids")
        return [str(v) for v in (listed if isinstance(listed, list) else [])
                + ([ev["customer"]] if ev.get("customer") else [])]

    @staticmethod
    def _number(ev):
        """한 명만 조회했을 때 그 고객 번호의 숫자"""
        people = Vaultkeeper._people(ev)
        found = re.search(r"(\d+)$", people[0]) if len(people) == 1 else None
        return int(found[1]) if found and len(found[1]) < 19 else None

    def _check_browse(self, ev, ctx, rows):
        """접수와 무관하게 고객을 훑는 조회"""
        account, when = ev["account"], ev["when"]
        if ctx["approval"] or ev.get("case_id"):
            return
        number = self._number(ev)
        if number is not None:
            seen = set(self.recent("numbers", account, when, SEQUENCE_WINDOW))
            if all(number - i in seen for i in range(1, SEQUENTIAL)):
                self.signal("고객 번호 순차 조회", 40, f"접수 없이 이어진 번호 {SEQUENTIAL}개 이상", "hold")
        if rows >= BULK_NO_CASE and self.recent("cases", account, when, WEEK):
            self.signal("접수 없는 대량 조회", 40, f"상담 접수로 일하는 계정이 {rows:,}건 조회", "hold")

    def _check_case(self, ev, ctx):
        """권한 안에서 조금씩 빼내는 상담원. 건수가 아니라 상담 접수와 맞는지를 본다."""
        blank, account, when = self._no_case(ev), ev["account"], ev["when"]
        if not blank or ctx["approval"]:
            return
        if ev["case_id"] in policy.CASES:
            self.signal("접수된 고객과 다른 고객 조회", 40, f"{ev['case_id']}의 고객이 아님", "hold")
        today = self.recent("cases", account, when, DAY) + [True]
        if sum(today) >= NO_CASES and sum(today) / len(today) > NO_CASE_RATIO:
            self.signal("상담 접수 없는 조회", 40, f"하루 {len(today)}건 중 {sum(today)}건", "hold")
        people = set(self.recent("no_case_by", str(ev.get("customer")), when, WEEK)) | {account}
        if ev.get("customer") and len(people) >= SHARED_CUSTOMER:
            self.signal("여러 상담원의 같은 고객 조회", 20,
                        f"접수 없이 상담원 {len(people)}명이 조회", "hold")

    def _check_source(self, ev, ctx):
        action, base = ev["action"], policy.profile(ev["account"])
        if ctx["approval"]:
            return
        if action == "secret_search" and base.get("role") not in policy.SECURITY_ROLES:
            self.signal("비밀키 검색", 40, str(ev.get("object")), "hold")
        elif action == "repo_clone":
            count, hired = max(1, ev["count"] or 1), base.get("hired")
            new = base.get("type") == "vendor" or (hired and (
                ev["when"].date() - date.fromisoformat(hired)).days < NEW_HIRE_DAYS)
            if new and count >= CLONES:
                self.signal("외부 인력의 저장소 대량 복제", 40, f"저장소 {count}개", "hold")
            if ev.get("owner") is not True:
                done = dict(self.recent("clones", ev["account"], ev["when"], DAY))
                done[str(ev.get("object"))] = count
                if sum(done.values()) >= CLONES:
                    self.signal("담당이 아닌 저장소 복제", 40,
                                f"하루 {sum(done.values())}개", "hold")
                slow = {n for n, _ in self.recent("clones", ev["account"], ev["when"], 2 * WEEK)}
                slow.add(str(ev.get("object")))
                if len(slow) >= SLOW_CLONES:
                    self.signal("담당이 아닌 저장소의 느린 복제", 40, f"14일에 {len(slow)}개", "hold")

    def _check_backup(self, ev, ctx):
        """복구 방해. 백업을 지우지 않고 설정만 바꿔도 같은 피해가 난다."""
        action, name = ev["action"], str(ev.get("object") or "")
        before, after = ev.get("before"), ev.get("after")
        if action in ("change_backup_policy", "delete_backup_job"):
            safer = (action == "change_backup_policy" and type(before) is int
                     and type(after) is int and after >= before)
            if not safer and not (ctx["approval"] or {}).get("approver2"):
                self.signal("백업 약화", 70, f"{name}: {before} → {after}. 두 사람의 승인이 필요함",
                            "block")
            elif not ctx["approval"]:
                self.signal("승인 없는 백업 설정 변경", 40, name, "hold")
        elif action == "backup_run" and ev.get("dest"):
            dest = str(ev["dest"])
            if dest not in policy.APPROVED_DESTS and dest.split(":")[0].upper() != ev["target"]:
                self.signal("승인되지 않은 곳으로 백업", 40, f"{name} → {dest}", "hold")
        elif action == "delete_job" and not ctx["approval"]:
            self.signal("작업 이력 삭제", 70, f"{name}. 직전 조회 내역 확인 필요", "block")
        elif action in ("archive", "file_copy") and DISK_IMAGE.search(name) and not ctx["approval"]:
            if self.recent("backup_changed", ev["account"], ev["when"], BACKUP_WINDOW):
                self.signal("백업 설정 변경 후 디스크 압축", 100, name, "block")
            else:
                self.signal("승인 없는 가상 디스크 복사", 40, name, "hold")

    def _check_access(self, ev):
        """추가 인증은 본인 확인일 뿐이다. 업무 서버가 아니면 승인이 있어야 한다."""
        base = policy.profile(ev["account"])
        known = ev["target"] in policy.ASSETS
        in_role = known and ev["target"] in base["servers"]
        # 담당자의 로그인 자체는 조회가 아니다. 이어지는 조회에서 확인한다.
        # 자동 실행 계정은 추가 인증을 할 수 없으므로 정해진 자료와 한도로 막는다.
        in_duty = in_role and (ev["action"] == "login" or base.get("type") == "service")
        reason = ("일치하는 작업 승인이 없음" if known
                  else f"{ev['target']}는 등록되지 않은 서버")
        if not in_duty:
            self.signal("승인 없는 고객정보 접근", 40, reason, "auth" if in_role else "hold")
        if "tables" in base and ev.get("table") and ev["table"] not in base["tables"]:
            self.signal("평소와 다른 자료 조회", 40, f"{ev['table']}는 이 계정의 대상이 아님", "hold")

    def _total(self, since=None, account=None, ticket=None):
        """since 이후는 모두 더한다. 시각을 과거로 꾸며도 누적에서 빠지지 않는다."""
        return sum(n for acc, day, tck, n in self.state.get("reads", [])
                   if (account is None or acc == account) and (since is None or day >= since)
                   and (ticket is None or tck == ticket))

    def _check_limit(self, ev, ctx, rows):
        account, approval = ev["account"], ctx["approval"]
        limit = (approval or policy.profile(account))["max_rows"]
        if rows > limit:
            self.signal("대량 조회", 40, f"조회 한도 초과: {rows:,}건 요청, 상한 {limit:,}건", "hold")
            return
        if not ctx["critical"]:
            return
        if approval:
            checks = [(f"{approval['ticket']} 누적", self._total(
                account=account, ticket=approval["ticket"]), limit)]
        else:
            def since(days):
                return (ev["when"].date() - timedelta(days=days - 1)).isoformat()
            checks = [("최근 1일 누적", self._total(since(1), account, ""), limit)]
            base = policy.profile(account)
            if not (base.get("type") == "service" and ev["target"] in base["servers"]):
                checks += [(f"최근 {days}일 누적", self._total(since(days), account, ""), cap)
                           for days, cap in LONG_TERM_LIMITS]
                checks.append(("모든 계정의 오늘 합계", self._total(since(1), ticket=""),
                               TOTAL_DAILY_LIMIT))
        for label, done, cap in checks:
            if done + rows > cap:
                self.signal("누적 대량 조회", 40,
                            f"조회 한도 초과: {label} {done + rows:,}건, 상한 {cap:,}건", "hold")
                return

    def _check_export(self, ev, ctx, rows):
        account, approval = ev["account"], ctx["approval"]
        today = ev["when"].date().isoformat()
        self.signal("반출 시도", 40, f"{ev['action']}로 자료를 내보내려 함")
        if approval:
            done = self.state.get("exports", {}).get(approval["ticket"], 0)
            cap = approval.get("max_export_rows", 0)
            if done + rows > cap:
                self.signal("반출 한도 초과", 0, f"누적 {done + rows:,}건, 상한 {cap:,}건", "hold")
        else:
            self.signal("반출 승인 없음", 0, "이 반출에 맞는 승인이 없음", "hold")
            source = self.state.get("files", {}).get(str(ev.get("object")))
            if source:
                self.signal("고객정보 파일 반출", 30, f"{source}이(가) 조회한 자료가 담긴 파일")
        if ctx["critical"]:
            readable = self._total(today, account) - self.state.get("sent", {}).get(
                f"{account}|{today}", 0)
            if rows > readable:
                # 조회 기록이 늦게 도착하는 중일 수 있으면 차단하지 않고 확인만 요구한다.
                late = ctx["order_gap"]
                self.signal("조회보다 많은 반출", 0 if late else 70,
                            f"조회한 {readable:,}건보다 많은 {rows:,}건 반출",
                            "auth" if late else "block", neutral=late)

    def _check_query(self, ev, ctx, rows):
        account, when = ev["account"], ev["when"]
        base = policy.profile(account)
        grade = ev.get("grade")
        if grade and grade not in base.get("grades", ()) and not ctx["approval"]:
            count = len(self.recent("grades", account, when, GRADE_WINDOW)) + 1
            self.signal("담당이 아닌 등급 조회", 20, f"{grade} 고객 조회")
            if count >= GRADE_QUERIES:
                self.signal("민감 고객 선별 조회", 40, f"1시간에 {grade} 고객 {count}회 조회", "hold")
        if ev.get("reason") == "" and len(self.recent(
                "blank", account, when, DAY)) + 1 >= BLANK_REASONS:
            self.signal("사유 없는 반복 조회", 20, f"하루 {BLANK_REASONS}회 이상")
        if base.get("resign_notice") and base["resign_notice"] <= when.date().isoformat():
            days = self.state.get("volume", {}).get(account, {})
            today = when.date().isoformat()
            past = [n for d, n in days.items() if d != today]
            total = days.get(today, 0) + rows
            if len(past) >= SURGE_DAYS and total >= SURGE_ROWS \
                    and total >= SURGE_RATIO * sum(past) / len(past):
                self.signal("퇴사 예정자의 조회 급증", 40,
                            f"오늘 {total:,}건, 평소 {sum(past) / len(past):,.0f}건", "hold")

    def _check_files(self, ev, ctx):
        action, account, when = ev["action"], ev["account"], ev["when"]
        name = str(ev.get("object") or "")
        if action == "screen_capture" and ctx["critical"]:
            count = len(self.recent("captures", account, when, CAPTURE_WINDOW)) + 1
            if count >= CAPTURES:
                self.signal("화면 캡처 반복", 40, f"{CAPTURE_WINDOW}분에 {count}회", "hold")
        elif action == "archive" and ev.get("real_type") \
                and not name.lower().endswith("." + str(ev["real_type"]).lower()):
            self.signal("파일 형식 위장", 40, f"{name}의 실제 형식은 {ev['real_type']}")
        elif action == "file_write" and ev.get("entropy") == "high":
            count = len(self.recent("encrypted", account, when, 1)) + 1
            if count >= CHANGE_FILES:
                self.signal("파일 대량 암호화", 100, f"1분에 {count}개", "block")
        elif action == "delete_backup" and not (ctx["approval"] or {}).get("approver2"):
            self.signal("승인 없는 백업 삭제", 70, "백업 삭제에는 두 사람의 승인이 필요함", "block")

    def observe(self, ev, ctx, result):
        action, account, when = ev["action"], ev["account"], ev["when"]
        today, rows = when.date().isoformat(), ev["rows"] or 0
        if action == "file_write" and ev.get("entropy") == "high":
            self.remember("encrypted", account, when, 1, 1)
        elif action in ("change_backup_policy", "delete_backup_job"):
            self.remember("backup_changed", account, when, 1, BACKUP_WINDOW)
        elif action == "repo_clone" and ev.get("owner") is not True and not ctx["approval"]:
            self.remember("clones", account, when,
                          [str(ev.get("object")), max(1, ev["count"] or 1)], 2 * WEEK)
        elif action == "query" and self._no_case(ev) is not None:
            self.remember("cases", account, when, self._no_case(ev), WEEK)
            if self._no_case(ev):
                self.remember("no_case_by", str(ev.get("customer")), when, account, WEEK)
        if action == "query" and not ev.get("case_id") and self._number(ev) is not None:
            self.remember("numbers", account, when, self._number(ev), SEQUENCE_WINDOW)
        if result != "성공":
            return
        if policy.sensitive_content(ev) or (ctx["critical"] and rows):
            self.remember("handled", account, when, 1, HANDLED_WINDOW)
            if ev.get("object") and action in ("file_read", *CARRIES):
                self.remember("sensitive_files", policy.plain_path(ev["object"]), when, 1, WEEK)
        ticket = ctx["approval"]["ticket"] if ctx["approval"] else ""
        if policy.is_export(ev):
            if ticket:
                table = self.state.setdefault("exports", {})
                table[ticket] = table.get(ticket, 0) + rows
            if ctx["critical"]:
                table, key = self.state.setdefault("sent", {}), f"{account}|{today}"
                table[key] = table.get(key, 0) + rows
            return
        name = ev.get("object")
        if ctx["critical"] and rows:
            self._add_read(account, today, ticket, rows)
            if name:
                self.state.setdefault("files", {})[str(name)] = account
        if action == "query":
            if ev.get("grade") and ev["grade"] not in policy.profile(account).get("grades", ()):
                self.remember("grades", account, when, 1, GRADE_WINDOW)
            if ev.get("reason") == "":
                self.remember("blank", account, when, 1, DAY)
            if policy.profile(account).get("resign_notice"):
                days = self.state.setdefault("volume", {}).setdefault(account, {})
                days[today] = days.get(today, 0) + rows
            service = policy.profile(account).get("type") == "service" and ctx["approval"]
            if not service and policy.CANARY_RECORDS & set(ev.get("record_ids") or ()):
                self.state["canary"] = (self.state.get("canary", []) + [ev["session_id"]])[-1000:]
        elif action == "screen_capture":
            self.remember("captures", account, when, 1, CAPTURE_WINDOW)

    def _add_read(self, account, day, ticket, rows):
        for row in self.state.setdefault("reads", []):
            if row[:3] == [account, day, ticket]:
                row[3] += rows
                return
        self.state["reads"].append([account, day, ticket, rows])


TURRET = Vaultkeeper
