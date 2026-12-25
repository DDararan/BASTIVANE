"""거래 감시: 금융 거래. 평소와 다른 이체, 수취인 변경, 자기 승인, 휴면 계좌, 중요 값 변경."""
import re
from datetime import date

import bastivane_policy as policy

from .base import Turret

NEW_PAYEE_DAYS = 7
AMOUNT_RATIO = 10                 # 평소 금액의 배수
LIMIT_RATIO = 0.8                 # 하루 한도에 가까운 금액
HIGH_AMOUNT = 1_000_000
WAIT_MINUTES = 24 * 60            # 수취인 변경, 휴면 해제 뒤 고액 이체를 미루는 시간

YOUNG_PAYEE_DAYS = 30             # 수취처 등록 후 이 기간은 새 수취처로 합산
YOUNG_DAILY, YOUNG_PAYEES = 20_000_000, 3   # 새 수취처로 보낸 하루 합계와 곳 수
ALERT_FACTOR = 10                 # 다른 포탑의 경고가 있으면 합계 기준을 이만큼 낮춘다
BURST_WINDOW, BURSTS, NIGHT_BURSTS = 10, 10, 5
SECOND_CHECK = 100_000_000        # 다른 경로로 한 번 더 확인할 승인 금액
CARD_WINDOW = 10
CARD_TRIES = 5                    # 한 접속 주소에서 거절된 서로 다른 카드 수
MANY_RECORDS = 10                 # 한 번에 바꾼 고객 정보 수
IMPORTANT = re.compile(r"limit|rate|grade|role|privilege|한도|금리|등급|권한|상태|:", re.I)
COLLECT_SOURCES = 20              # 하루 동안 한 수취처로 돈을 보낸 서로 다른 고객 계좌 수
DAY = 24 * 60
DOUBT_DAYS, ENTITY_DAYS = 30, 7   # 승인 없이 바뀐 값, 승인 없이 바뀐 고객을 기억하는 기간
VALUE = re.compile(r"\d[\d.\-]{6,}\d|[\w\-]+(?:\.[\w\-]+)*\.[a-z]{2,}", re.I)   # 계좌, 주소
DATE = re.compile(r"\d{4}-\d\d-\d\d")


class Ledgerwatch(Turret):
    name, title = "ledgerwatch", "거래 감시"

    def check(self, ev, ctx):
        action, name = ev["action"], str(ev.get("object"))
        self._check_scope(ev, ctx)
        self._check_doubt(ev, ctx)
        if action == "transfer":
            self._check_key(ev)
            self._check_executed(ev)
            self._check_transfer(ev, ctx)
        elif action == "batch_transfer":
            self._check_key(ev)
            self._check_batch(ev, ctx)
        elif action == "cash_dispense":
            if ev.get("ledger_result") != "approved" and not ctx["approval"]:
                self.signal("원장 승인 없는 현금 방출", 100, f"{ev['amount'] or 0:,}원", "block")
        elif action == "change_payee":
            self._check_payee(ev, ctx)
        elif action == "delete_record" and not self._may_delete(ev, ctx):
            self.signal("거래 기록 삭제", 100, f"{name}. 취소는 정식 절차로만 가능", "block")
        elif action == "printer_stop" and not ctx["approval"]:
            self.signal("확인서 출력 중단", 40, name, "hold")
        elif action == "cancel_transfer":
            if name not in self.state.get("registered", {}):
                self.signal("등록 기록 없는 거래 취소", 40, name, "auth")
            elif name in self.state.get("approved", []):
                self.signal("승인이 끝난 거래 취소", 40, name, "hold")
        elif action == "library_load" and (
                not ctx["approval"] or ev.get("file_hash") not in policy.APPROVED_HASHES):
            self.signal("승인되지 않은 라이브러리 적재", 100, f"{name} → {ev.get('into')}", "block")
        elif action == "card_authorize":
            self._check_card(ev, ctx)
        elif action == "approve_transfer":
            self._check_screen(ev)
            owner = self.state.get("registered", {}).get(str(ev.get("object")))
            if owner == ev["account"]:
                self.signal("자기 승인", 70, f"{ev.get('object')}의 등록자와 승인자가 같음", "block")
            elif owner is None:
                self.signal("등록 기록 없는 거래 승인", 40, str(ev.get("object")), "auth")
            self._check_registered(ev)
        elif action == "activate_account" and not ctx["approval"] and name in policy.BASELINE:
            self.signal("승인 없는 사용자 계정 재개", 40, name, "hold")
        elif action == "activate_account" and not ctx["approval"]:
            self.signal("승인 없는 휴면 계좌 해제", 20, str(ev.get("object")))
        elif action == "update_record" and not ctx["approval"] and self._routine(ev, ctx):
            self.signal("고객 정보 변경", 10, f"{name}. 담당 창구의 일상 변경")
        elif action == "update_record" and not ctx["approval"]:
            self.signal("승인 없는 중요 값 변경", 40,
                        f"{ev.get('object')}: {ev.get('before')} → {ev.get('after')}", "hold")

    def _check_scope(self, ev, ctx):
        """승인에 금액, 건수, 대상이 적혀 있으면 실제 실행도 그 안이어야 한다."""
        approval = ctx["approval"]
        if not approval or ev["action"] in ("batch_transfer", "card_authorize"):
            return                          # 이 둘은 아래에서 따로 대조한다
        over = [f"{label} {ev[field]:,}, 승인 {approval[cap]:,}"
                for field, cap, label in (("amount", "max_amount", "금액"), ("count", "max_count", "건수"))
                if ev[field] is not None and approval.get(cap) is not None and ev[field] > approval[cap]]
        if approval.get("objects") and ev.get("object") and ev["object"] not in approval["objects"]:
            over.append(f"대상 {ev['object']}")
        if over:
            self.signal("승인 범위를 벗어난 실행", 40, f"{approval['ticket']}: " + ", ".join(over), "hold")

    def _check_executed(self, ev):
        """등록하고 승인받은 거래는 그 내용 그대로만 실행한다."""
        name = str(ev.get("object"))
        if name not in self.state.get("registered", {}):
            return
        signed = self.state.get("signed", {}).get(name)
        if signed is None:
            self.signal("승인 전 거래 실행", 40, name, "hold")
            return
        for field, label in (("amount", "금액"), ("payee", "수취처")):
            if signed[field] is not None and ev.get(field) is not None and signed[field] != ev[field]:
                self.signal("승인과 다른 거래 실행", 40,
                            f"{name}의 {label}: 승인 {signed[field]}, 실행 {ev[field]}", "hold")

    def _check_payee(self, ev, ctx):
        """돈 받을 곳을 바꾸는 일. 사람은 달라도 새 계좌가 같으면 한 사람의 짓으로 본다."""
        if ctx["approval"] or policy.verified(ev):
            return
        payee = str(ev.get("payee"))
        others = set(self.recent("payee_by", payee, ev["when"], DOUBT_DAYS * DAY)) - {ev["account"]}
        if others and payee not in policy.COLLECTORS:
            self.signal("여러 사람의 수취 계좌를 한 곳으로 변경", 40, f"{len(others) + 1}명 → {payee}", "hold")
        if not ctx["registered"]:
            self.signal("미등록 단말의 수취 계좌 변경", 40, f"확인 기록 없이 {payee}(으)로 변경", "auth")

    def _check_doubt(self, ev, ctx):
        """승인 없이 바뀐 계좌, 주소를 나중에 누가 쓰든 멈추고 확인한다. 쓰는 사람의 책임은 아니다."""
        texts = [str(ev[f]) for f in ("payee", "dest", "arg") if ev.get(f)]
        old = ev.get("payee_since") and not self._young(ev)
        doubted = self.state.get("doubted", {})
        used = {v for t in texts for v in VALUE.findall(t)} & set(doubted)
        if used and not old and not policy.verified(ev) and any(
                self.recent("doubted", v, ev["when"], DOUBT_DAYS * DAY) for v in used):
            self.signal("승인 없이 바뀐 값의 사용", 0, ", ".join(sorted(used)[:3]), "hold", neutral=True)
        if ev["action"] in ("transfer", "card_authorize") and (ev["amount"] or 0) >= HIGH_AMOUNT \
                and not ctx["approval"] and not policy.verified(ev):
            for entity in self.state.get("entities", {}):
                if any(re.match(re.escape(entity) + r"(?!\w)", v) or re.match(re.escape(v) + r"(?!\w)", entity)
                       for v in (str(ev.get("object") or "-"), ev["account"])) \
                        and self.recent("entities", entity, ev["when"], ENTITY_DAYS * DAY):
                    self.signal("승인 없는 변경이 시도된 고객의 고액 거래", 0, entity, "hold", neutral=True)
                    break

    def _note_change(self, ev, ctx):
        """승인도 확인도 없는 변경이 남긴 값을 기억한다. 막힌 변경도 기억한다."""
        after, before = ev.get("after"), str(ev.get("before"))
        if ctx["approval"] or policy.verified(ev) or ev["action"] == "change_payee":
            return
        if isinstance(after, str):
            for value in set(VALUE.findall(after)) - set(VALUE.findall(before)):
                if not DATE.fullmatch(value) and value not in policy.COLLECTORS | policy.APPROVED_DESTS:
                    self.remember("doubted", value, ev["when"], 1, DOUBT_DAYS * DAY)
        if ev["action"] == "update_record" and "/" in str(ev.get("object")) and after is not None:
            entity = str(ev["object"]).split("/")[0]
            if entity:
                self.remember("entities", entity, ev["when"], 1, ENTITY_DAYS * DAY)
        for group in ("doubted", "entities"):      # 이름을 늘려도 상태가 끝없이 커지지 않게 한다
            table = self.state.get(group, {})
            while len(table) > 5_000:
                del table[next(iter(table))]

    @staticmethod
    def _may_delete(ev, ctx):
        """승인과 정확히 맞는 삭제인지. 고객 자료와 핵심 서버는 두 사람의 승인과 건수가 필요하다."""
        approval = ctx["approval"]
        if not approval:
            return False
        if approval.get("tables") and (ev.get("table") or ev.get("object")) not in approval["tables"]:
            return False
        if policy.ASSETS.get(ev["target"]) == "normal":
            return True
        count = ev["count"] if ev["count"] is not None else ev["rows"]
        return bool(approval.get("approver2") and count is not None
                    and count <= max(approval.get("max_count") or 0, approval.get("max_rows") or 0))

    @staticmethod
    def _routine(ev, ctx):
        """창구 직원이 자기 업무 서버에서 고객 정보를 한 건씩 고치는 일인지.
        바꾼 값이 기록되어 있거나 한도, 등급처럼 중요한 항목이면 아니다."""
        return (ctx["registered"] and not ctx["off_hours"] and not ctx["critical"]
                and ev["target"] in policy.profile(ev["account"])["servers"]
                and ev.get("before") is None and ev.get("after") is None
                and (ev["count"] or 1) <= MANY_RECORDS and not IMPORTANT.search(str(ev.get("object"))))

    def _check_registered(self, ev):
        """승인하는 내용과 사람이 등록 당시와 맞는지 대조한다."""
        name = str(ev.get("object"))
        made = self.state.get("details", {}).get(name)
        if not made:
            return
        if made["device"] == ev["device"]:
            self.signal("등록한 단말에서 승인", 40, f"{name}을(를) {ev['device']}에서 등록하고 승인", "hold")
        for field, label in (("amount", "금액"), ("payee", "수취처")):
            if made[field] is not None and ev.get(field) is not None and made[field] != ev[field]:
                self.signal("등록 내용과 다른 승인", 40,
                            f"{name}의 {label}: 등록 {made[field]}, 승인 {ev[field]}", "hold")

    def _check_collect(self, ev):
        """여러 고객의 돈을 한 곳으로 모으는 이체. 금액이 작고 오래된 수취처여도 본다."""
        payee = str(ev.get("payee"))
        if payee in policy.COLLECTORS or not ev.get("object"):
            return
        sources = set(self.recent("collect", payee, ev["when"], DAY)) | {str(ev["object"])}
        if len(sources) >= COLLECT_SOURCES:
            self.signal("여러 계좌에서 한 곳으로 모으는 이체", 40,
                        f"하루에 계좌 {len(sources)}개 → {payee}", "hold")

    def _check_key(self, ev):
        key = ev.get("api_key")
        if key and ev.get("src_host") not in policy.API_KEYS.get(key, ()):
            self.signal("등록되지 않은 곳의 결제 키 사용", 100,
                        f"{ev.get('src_host') or '알 수 없는 장비'}에서 사용", "block")

    def _check_batch(self, ev, ctx):
        approval, name = ctx["approval"], str(ev.get("object"))
        if not approval:
            self.signal("승인 없는 묶음 이체", 40, name, "hold")
            return
        for field, cap, label in (("amount", "max_amount", "금액"), ("count", "max_count", "건수")):
            if ev[field] is None or ev[field] > approval.get(cap, 0):
                self.signal("묶음 이체의 승인 범위 초과", 40, f"{name}의 {label} {ev[field]}, "
                            f"승인 {approval.get(cap, 0):,}", "hold")

    def _check_card(self, ev, ctx):
        """스위치 서버의 응답을 믿지 않고 원장의 판정과 대조한다."""
        name, answer, ledger = str(ev.get("object")), ev.get("switch_result"), ev.get("ledger_result")
        # 결제 중계 계정이 통째로 멈추지 않도록, 의심스러운 접속 주소의 결제만 보류한다.
        origin = str(ev.get("client_ip") or "")
        tried = set(self.recent("declined", origin, ev["when"], DAY)) if origin else set()
        if len(tried) >= CARD_TRIES:
            self.signal("카드 번호 시험 뒤의 결제", 0, f"{origin}에서 거절된 카드 {len(tried)}개",
                        "hold", neutral=True)
        # 원장 점검 중 대행 승인은 작업 승인이 있고 원장이 거절한 것이 아닐 때만 인정한다.
        approval = ctx["approval"]
        standin = approval and ledger == "timeout" and (ev["amount"] or 0) <= approval.get(
            "max_amount", 0)
        if answer == "approved" and ledger != "approved" and not standin:
            self.signal("승인 응답과 원장 불일치", 100, f"{name}: 원장 판정 {ledger}. 카드 정지 필요",
                        "block")
        places = set(self.recent("cards", name, ev["when"], CARD_WINDOW)) | {ev.get("country")}
        if len(places - {None}) >= 2:
            self.signal("여러 나라의 동시 인출", 100, f"{name}: {CARD_WINDOW}분에 "
                        f"{len(places - {None})}개국. 카드 정지 필요", "block")

    def _check_screen(self, ev):
        shown, signed = ev.get("shown_hash"), ev.get("signed_hash")
        if shown != signed:
            self.signal("승인 화면과 실제 거래 불일치", 100, str(ev.get("object")), "block")
        elif (ev["amount"] or 0) >= SECOND_CHECK and not ev.get("second_channel") \
                and ev.get("callback") != "verified":
            self.signal("다른 경로의 확인 없음", 40, f"{ev['amount']:,}원 승인", "auth")

    def _young(self, ev):
        since = ev.get("payee_since")
        return str(ev.get("payee")) not in policy.profile(ev["account"]).get("payees", {}) and (
            not since or (ev["when"].date() - date.fromisoformat(since)).days < YOUNG_PAYEE_DAYS)

    def _check_flow(self, ev, ctx):
        """한 건씩은 정상인 이체를 합쳐서 본다. 다른 포탑이 경고한 계정이면 기준을 낮춘다."""
        account, when, amount = ev["account"], ev["when"], ev["amount"]
        base = policy.profile(account)
        advice = "auth" if base.get("type") == "customer" else "hold"
        warned = any(turret != self.name for turret, _, _ in ctx["alerts"])
        factor = ALERT_FACTOR if warned else 1
        note = " (다른 포탑의 경고로 기준 강화)" if warned else ""
        hour = self.recent("sent", account, when, 60)
        for cap, total, unit in (("hourly_amount", sum(a for a, _ in hour) + amount, "원"),
                                 ("hourly_count", len(hour) + 1, "건")):
            if cap in base and total > base[cap] // factor:
                self.signal("시간당 이체 상한 초과", 40,
                            f"{total:,}{unit}, 상한 {base[cap] // factor:,}{unit}{note}", advice)
        if not self._young(ev):
            return
        done = self.recent("young", account, when, DAY)
        total, payees = sum(a for a, _ in done) + amount, {p for _, p in done} | {str(ev.get("payee"))}
        limit = base.get("young_daily", YOUNG_DAILY) // factor
        if total > limit or (len(payees) >= YOUNG_PAYEES and total >= HIGH_AMOUNT):
            self.signal("새 수취처 이체 합계", 40, f"하루 {len(payees)}곳 {total:,}원, "
                        f"기준 {limit:,}원 또는 {YOUNG_PAYEES}곳{note}", advice)
        if amount >= HIGH_AMOUNT and not ctx["registered"]:
            self.signal("미등록 단말의 새 수취처 고액 이체", 40, f"{amount:,}원", "auth")
        if len(payees) >= YOUNG_PAYEES and not ctx["registered"]:
            self.signal("미등록 단말의 여러 새 수취처", 40, f"하루 {len(payees)}곳", "auth")
        if ev.get("reason_code") in ("confidential", "urgent") and amount >= HIGH_AMOUNT \
                and ev.get("callback") != "verified":
            self.signal("확인 전화 없는 긴급, 비밀 송금", 40, f"{amount:,}원. 등록된 번호로 되묻기 필요",
                        advice)
        count = len(self.recent("burst", account, when, BURST_WINDOW)) + 1
        cap = NIGHT_BURSTS if ctx["off_hours"] else BURSTS
        if count >= cap:
            self.signal("새 수취처로 연속 이체", 70, f"{BURST_WINDOW}분에 {count}건", "block")

    def _check_transfer(self, ev, ctx):
        account, when = ev["account"], ev["when"]
        if ev["amount"] is None:
            self.signal("금액 없는 이체", 40, "이체 기록에 금액이 없음", "hold")
            return
        if ctx["approval"]:
            return
        self._check_flow(ev, ctx)
        self._check_collect(ev)
        amount, base = ev["amount"], policy.profile(account)
        payee, since = str(ev.get("payee")), ev.get("payee_since")
        new = payee not in base.get("payees", {}) and (
            not since or (when.date() - date.fromisoformat(since)).days < NEW_PAYEE_DAYS)
        confirmed = ctx["registered"] and ev.get("callback") == "verified" \
            and ev.get("second_channel") == "verified"
        if new and not confirmed and "usual_amount" in base and (
                amount >= AMOUNT_RATIO * base["usual_amount"]
                or amount >= LIMIT_RATIO * base["daily_limit"]):
            self.signal("신규 수취인 고액 이체", 50,
                        f"{amount:,}원, 평소 {base['usual_amount']:,}원", "auth")
        if amount >= HIGH_AMOUNT and payee in self.recent("payees", account, when, WAIT_MINUTES):
            self.signal("수취인 변경 직후 이체", 50, f"변경 후 24시간 안에 {amount:,}원", "hold")
        if ev.get("object") and self.recent("activated", str(ev["object"]), when, WAIT_MINUTES):
            self.signal("휴면 해제 직후 이체", 50, f"{ev['object']}에서 {amount:,}원", "hold")

    def observe(self, ev, ctx, result):
        if ev["action"] == "transfer" and not ctx["approval"] and self._young(ev):
            self.remember("burst", ev["account"], ev["when"], 1, BURST_WINDOW)   # 막힌 시도도 센다
        if ev["action"] == "transfer" and not ctx["approval"] and ev.get("object"):
            self.remember("collect", str(ev.get("payee")), ev["when"], str(ev["object"]), DAY)
        if ev["action"] == "card_authorize" and ev.get("client_ip") \
                and "approved" not in (ev.get("switch_result"), ev.get("ledger_result")):
            self.remember("declined", str(ev["client_ip"]), ev["when"], str(ev.get("object")), DAY)
        if ev["action"] == "card_authorize" and ev.get("country"):
            self.remember("cards", str(ev.get("object")), ev["when"], ev["country"], CARD_WINDOW)
        if ev["action"] == "change_payee" and not policy.verified(ev) and not ctx["approval"]:
            self.remember("payee_by", str(ev.get("payee")), ev["when"], ev["account"], DOUBT_DAYS * DAY)
        self._note_change(ev, ctx)
        if result != "성공":
            return
        if ev["action"] == "transfer" and not ctx["approval"]:
            value = [ev["amount"], str(ev.get("payee"))]
            self.remember("sent", ev["account"], ev["when"], value, 60)
            if self._young(ev):
                self.remember("young", ev["account"], ev["when"], value, DAY)
        elif ev["action"] == "approve_transfer":
            self.state.setdefault("signed", {})[str(ev.get("object"))] = {
                "amount": ev["amount"], "payee": ev.get("payee")}
            self.state["approved"] = (self.state.get("approved", []) + [str(ev.get("object"))])[-10_000:]
        elif ev["action"] == "change_payee":
            self.remember("payees", ev["account"], ev["when"], str(ev.get("payee")), WAIT_MINUTES)
        elif ev["action"] == "register_transfer":
            # 먼저 등록한 사람을 유지한다. 다시 등록해 등록자를 바꿔치기하지 못하게 한다.
            self.state.setdefault("registered", {}).setdefault(str(ev.get("object")), ev["account"])
            self.state.setdefault("details", {}).setdefault(str(ev.get("object")), {
                "device": ev["device"], "amount": ev["amount"], "payee": ev.get("payee")})
        elif ev["action"] == "update_record" and str(ev.get("object")) in self.state.get("details", {}):
            # 승인받아 내용을 고친 거래는 고친 내용으로 다시 승인받아야 한다.
            name, after = str(ev["object"]), str(ev.get("after")).replace(",", "")
            made = self.state["details"][name]
            made.update({"amount": int(after)} if after.isdecimal() else {"amount": None, "payee": None})
            self.state.get("signed", {}).pop(name, None)
            self.state["approved"] = [n for n in self.state.get("approved", []) if n != name]
        elif ev["action"] == "activate_account" and not ctx["approval"]:
            self.remember("activated", str(ev.get("object")), ev["when"], 1, WAIT_MINUTES)


TURRET = Ledgerwatch
