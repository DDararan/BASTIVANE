"""망루: 내부 이동. 무관한 서버, 접속 경로, 스캔, 고속 탐색, 배포 악용."""
import re
from datetime import timedelta

import bastivane_policy as policy

from .base import Turret

SCAN_WINDOW, SCAN_SERVERS = 10, 10        # 10분 안에 접속한 서로 다른 서버 수
SCAN_NEW_SERVERS = 5                      # 그중 업무와 무관한 서버 수
SPEED_LIMIT = 30                          # 사람 계정의 분당 요청 수
CREDENTIAL_WINDOW, NEW_SERVERS = 30, 2    # 계정정보 파일을 읽은 뒤 처음 가는 서버 수

SCRIPT = re.compile(r"\.(exe|dll|scr|com|bat|cmd|ps1|vbs|js|hta|lnk|msi|jar|sh|iso)$", re.I)
REMOTE_TOOL = re.compile(r"remote|tunnel|proxy|vnc|rdp|vpn|teamviewer|anydesk|screenconnect|ngrok|ssh", re.I)
KVM = re.compile(r"kvm", re.I)
KEYBOARD = re.compile(r"keyboard|hid|input", re.I)
TYPING_SECONDS = 10                       # 장치를 꽂고 사람이 명령을 실행하기에는 너무 짧은 시간
VERSION = re.compile(r"[-_@ ]v?\d[\w.]*$")
ACCOUNT_FILES = re.compile(r"(^|[\\/])(ntds\.dit|sam|security|system|shadow|krb5\.keytab)$", re.I)
SHADOW_WINDOW = 30                        # 볼륨 복사본을 만든 뒤 파일 복사를 의심하는 시간
BEACON_WINDOW, BEACONS = 15, 10           # 승인되지 않은 외부 목적지로 반복한 연결 수
DAY, SLOW_BEACONS = 24 * 60, 6            # 하루 동안 띄엄띄엄 반복한 연결 수
BIG_UPLOAD = 10_000_000                   # 승인되지 않은 외부로 한 번에 보낸 바이트 수
TAINT_WINDOW = 7 * DAY                    # 검사받지 않은 USB에서 온 파일을 기억하는 시간
# 서버가 스스로 실행하는 위치와 그것을 등록하는 명령
AUTORUN = re.compile(r"/cron(\.\w+|tabs?)?(/|$)|/systemd/|/init\.d/|/inittab$|/rc[\w.]*(/|$)|/authorized_keys$"
                     r"|/start menu/.*startup/|/windows/system32/tasks/|/launch(daemons|agents)/", re.I)
AUTORUN_COMMAND = re.compile(r"\bcrontab\b(?!\s+-l)|\bschtasks\b.*/(create|change)|\bsystemctl\s+enable\b"
                             r"|\bmkssys\b|\bmkitab\b", re.I)
# 'routine'이라고 적혀 있어도 되돌리기 어렵거나 방어를 약하게 하는 명령은 승인이 필요하다.
HARMFUL_COMMAND = re.compile(
    r"manage-bde\b.*-(on|lock|protectors|forcerecovery|changekey)|\b(enable|lock)-bitlocker|\bcryptsetup\b"
    r"|\bopenssl\s+enc\b|\bgpg\b.*(-c\b|--symmetric)|\bcipher\s+/[ew]"                      # 암호화
    r"|\brm\s+-\w*[rf]|\bdel\s+.*/[sq]|\brd\s+/s|\bmkfs|\bformat\s+\w:|\bdd\b.*\bof=|\b(shred|wipefs)\b"
    r"|\b(vssadmin|wbadmin|wmic\s+shadowcopy)\b.*delete|\b(drop|truncate)\s+(table|database|schema)\b"  # 삭제
    r"|\bsystemctl\s+(stop|disable|mask)|\bsc(\.exe)?\s+(stop|delete|config)|\bnet\s+stop|\bsetenforce\s+0"
    r"|set-mppreference|\biptables\s+-(f|p)|\bufw\s+disable|\bauditctl\s+-(d|e\s*0)|advfirewall.*\boff\b"  # 방어 해제
    r"|lsass|mimikatz|\bntdsutil\b|\breg\s+save\b|secretsdump"                                  # 계정정보
    r"|\b(useradd|usermod|visudo|chpasswd)\b|\bnet\s+(user|localgroup)\b.*/add"                 # 계정
    r"|\b(curl|wget)\b.*\|\s*(ba|k|z)?sh|\s-e(nc|ncodedcommand)\b|/dev/tcp/|\bnc\b.*\s-e\b|certutil.*-urlcache", re.I)
WRITES = ("file_write", "file_copy")
SERVER_ACTIONS = ("remote_access", "run_command", "process_start", *WRITES)
MONTH, FIRST_USE_DAYS, FIRST_USES = 30 * 24 * 60, 7, 4   # 처음 쓰는 탐색 명령의 종류
USB_WINDOW = 5
VM_WINDOW, VM_OFF = 10, 5
GROUP_WINDOW = 24 * 60                    # 권한 그룹에 넣은 계정을 믿지 않는 시간
INSTALL_WINDOW, PUBLISH_WINDOW, PUBLISHES = 10, 60, 3


class Watchtower(Turret):
    name, title = "watchtower", "망루"

    def check(self, ev, ctx):
        action, account = ev["action"], ev["account"]
        if action in ("logout", "login_failed"):
            return
        base = policy.profile(account)
        human = base.get("type", "human") != "service"
        outside = ev["target"] not in base["servers"] and not ctx["approval"]

        if human:
            speed = len(self.recent("speed", account, ev["when"], 1)) + 1
            if speed >= SPEED_LIMIT:
                self.signal("사람이 낼 수 없는 속도", 40, f"1분에 요청 {speed}회", "hold")
        self._check_route(ev, ctx, base)

        if action == "remote_access":
            if outside:
                self.signal("무관한 서버 이동", 20, f"평소 {ev['target']} 접속 이력 없음")
            if not ctx["approval"] and (human or outside):
                servers = set(self.recent("moves", account, ev["when"], SCAN_WINDOW))
                servers.add(ev["target"])
                new = servers - set(base["servers"])
                if len(servers) >= SCAN_SERVERS or len(new) >= SCAN_NEW_SERVERS:
                    self.signal("내부 스캔", 40,
                                f"{SCAN_WINDOW}분 안에 서버 {len(servers)}대 접속, 무관한 서버 {len(new)}대", "hold")
            if outside and self.recent("credentials", account, ev["when"], CREDENTIAL_WINDOW):
                new = set(self.recent("new_servers", account, ev["when"], CREDENTIAL_WINDOW))
                new.add(ev["target"])
                if len(new) >= NEW_SERVERS:
                    self.signal("계정정보 열람 후 이동", 70,
                                f"계정정보 파일을 읽은 뒤 처음 가는 서버 {len(new)}대", "block")
        if (outside and ev["target"] not in base.get("contract_servers", (ev["target"],))
                and action not in ("login", "list_privileges")):
            self.signal("계약 범위 밖 접속", 70, f"계약에 없는 서버 {ev['target']}", "block")

        if not human and outside and action in SERVER_ACTIONS:
            self.signal("서비스 계정의 등록 밖 서버 사용", 40, f"{action} → {ev['target']}", "hold")
        name = policy.plain_path(ev.get("object"))
        if not ctx["approval"] and (action in WRITES and AUTORUN.search(name)
                                    or action == "run_command" and AUTORUN_COMMAND.search(name)):
            self.signal("승인 없는 자동 실행 등록", 40, name, "hold")

        if action == "run_command" and not ctx["approval"] and (
                HARMFUL_COMMAND.search(name) or ev.get("encrypted") is True):
            self.signal("승인 없는 위험 명령", 40, name, "hold")
        if action == "cert_issue" and ev.get("object") != account \
                and not (ctx["approval"] or {}).get("approver2"):
            self.signal("다른 사람 이름의 인증서 발급", 70, f"{account}이(가) {name}의 인증서를 신청", "block")

        if action == "deploy_file":
            self._check_deploy(ev, ctx)
        elif action == "web_file_create" and not ctx["approval"]:
            self.signal("승인 없는 웹 파일 생성", 70, str(ev.get("object")), "block")

        self._check_programs(ev, ctx)
        self._check_directory(ev, ctx)
        self._check_discovery(ev, ctx, base)
        self._check_usb(ev, ctx)
        self._check_virtual(ev, ctx)
        self._check_packages(ev, ctx)

    def _check_programs(self, ev, ctx):
        """원격제어와 터널. 징후 하나로는 차단하지 않고 겹치거나 반복될 때 올린다."""
        action, name = ev["action"], str(ev.get("object") or "")
        if action in ("process_start", "run_command") and not ctx["approval"] and self.recent(
                "keyboards", ev["device"], ev["when"], TYPING_SECONDS / 60):
            self.signal("장치 연결 직후 자동 실행", 70, f"{name}. 꽂은 지 {TYPING_SECONDS}초 안에 실행",
                        "block")
        refused = set(self.recent("refused", ev["target"], ev["when"], MONTH))
        if refused & {VERSION.sub("", str(ev.get(k))) for k in ("parent", "object") if ev.get(k)}:
            self.signal("반입이 거부된 패키지의 활동", 40, f"{ev.get('parent') or name}", "hold")
        if action == "file_read" and ev.get("origin") in ("download", "mail") and SCRIPT.search(name):
            self.signal("내려받은 실행 파일 열기", 10, name)
        if action == "device_attach" and KVM.search(f"{name} {ev.get('device_class')}"):
            self.signal("원격 조종 장치 연결", 20, name)
        elif action == "process_start" and name not in policy.APPROVED_PROGRAMS and not ctx["approval"] \
                and ev.get("origin") != "usb":
            if REMOTE_TOOL.search(name):
                self.signal("승인되지 않은 원격제어 도구", 20, name, "hold")
            else:
                self.signal("승인 목록에 없는 프로그램", 10, name)
            if ev.get("signed") is False and not ctx["approval"] \
                    and ev.get("file_hash") not in policy.APPROVED_HASHES:
                self.signal("서명 없는 프로그램 실행", 40, name, "hold")
            if ev.get("portable") is True:
                self.signal("설치 없이 실행", 10, f"{name}을(를) 임시 폴더에서 실행")
        elif action == "net_connect" and ev.get("dest") not in policy.APPROVED_DESTS:
            self.signal("승인되지 않은 외부 연결", 20, f"목적지 {ev.get('dest')}")
            if (ev["bytes"] or 0) >= BIG_UPLOAD and not ctx["approval"]:
                self.signal("승인되지 않은 외부로 대량 전송", 40, f"{ev['bytes']:,}바이트", "hold")
            key = f"{ev['device']}|{ev.get('dest')}"
            count = len(self.recent("connects", key, ev["when"], BEACON_WINDOW)) + 1
            if count >= BEACONS:
                self.signal("외부로 반복 연결", 70,
                            f"{BEACON_WINDOW}분에 {ev.get('dest')}로 {count}회", "block")
            count = len(self.recent("connects", key, ev["when"], DAY)) + 1
            if count >= SLOW_BEACONS:
                self.signal("외부로 느린 반복 연결", 40, f"하루에 {ev.get('dest')}로 {count}회", "hold")

    def _check_directory(self, ev, ctx):
        action, name = ev["action"], str(ev.get("object") or "")
        # 정상 복제는 도메인 서버끼리만 한다. 수동 작업은 두 사람의 승인이 있어야 한다.
        server = ev["device"] in policy.DIRECTORY_SERVERS or (
            ctx["registered"] and policy.ASSETS.get(ev["device"]) == "core"
            and policy.profile(ev["account"]).get("type") == "service")
        if action == "directory_replicate" and not server \
                and not (ctx["approval"] or {}).get("approver2"):
            self.signal("계정 데이터베이스 복제", 100,
                        "도메인 컨트롤러가 아닌 장비의 복제. 모든 관리자 비밀번호 교체 필요", "block")
        if ctx["approval"]:
            return
        if action == "shadow_copy":
            self.signal("승인 없는 볼륨 복사본", 20, f"{ev['target']} {name}")
        elif action in ("file_copy", "archive", "file_read") and ACCOUNT_FILES.search(name):
            self.signal("계정 데이터베이스 탈취", 100,
                        f"{name} 복사. 모든 관리자 비밀번호 교체 필요", "block")
        elif action in ("file_copy", "archive") and self.recent(
                "shadows", f"{ev['account']}|{ev['target']}", ev["when"], SHADOW_WINDOW):
            self.signal("볼륨 복사본에서 파일 복사", 40, name, "hold")

    def _check_discovery(self, ev, ctx, base):
        """정상 관리 도구만 쓰는 잠복. 하루가 아니라 한 달의 기록과 비교한다."""
        if ev["action"] == "log_export" and base.get("role") not in policy.SECURITY_ROLES \
                and not ctx["approval"]:
            self.signal("보안 담당이 아닌 로그 반출", 40, str(ev.get("object")), "hold")
        name = self._discovery(ev)
        if name and not ctx["approval"]:
            first = {**self.state.get("commands", {}).get(ev["account"], {})}
            first.setdefault(name, [ev["when"].isoformat()] * 2)
            since = (ev["when"] - timedelta(days=FIRST_USE_DAYS)).isoformat()
            fresh = [n for n, (began, _) in first.items() if began > since]
            if len(fresh) >= FIRST_USES:
                self.signal("처음 쓰는 탐색 명령 증가", 30,
                            f"{FIRST_USE_DAYS}일 안에 새로 쓴 종류 {len(fresh)}개", "auth")

    @staticmethod
    def _discovery(ev):
        if ev["action"] == "run_command" and ev.get("kind") == "discovery":
            return str(ev.get("object"))
        return "log_export" if ev["action"] == "log_export" else None

    def _check_usb(self, ev, ctx):
        """망분리를 USB로 넘는 악성코드. 자료 반출은 금고지기가 본다."""
        action, media = ev["action"], str(ev.get("media_id"))
        if action == "usb_attach":
            scanned = ev.get("scan_id") and policy.MEDIA_SCANS.get(ev["scan_id"]) == media
            if not scanned:
                zone = ev.get("last_zone")
                self.signal("검사받지 않은 USB", 40 if zone != "internal" else 10,
                            f"{media}, 직전 사용 망 {zone or '알 수 없음'}",
                            "hold" if zone != "internal" else None)
        elif action == "process_start" and not ctx["approval"]:
            name = str(ev.get("object") or "")
            recent = self.recent("usb", ev["device"], ev["when"], USB_WINDOW)
            if self._tainted(ev, name):
                self.signal("USB에서 복사한 파일 실행", 70, f"{name}. 검사받지 않은 USB에서 옴", "block")
            if ev.get("origin") == "usb" or any(name.startswith(m + "/") for m in recent):
                self.signal("USB의 실행 파일 실행", 70, name, "block")
        elif action == "usb_copy" and (ev.get("hidden") is True
                                       or SCRIPT.search(str(ev.get("object") or ""))):
            self.signal("USB에 숨김 또는 실행 파일 생성", 30, str(ev.get("object")))

    def _tainted(self, ev, name):
        return policy.plain_path(name) in self.recent("tainted", ev["device"], ev["when"], TAINT_WINDOW)

    def _track_usb(self, ev):
        """검사받지 않은 USB에서 온 파일은 복사하거나 이름을 바꿔도 이어서 추적한다."""
        media, when = ev.get("media_id"), ev["when"]
        clean = media and (policy.MEDIA_SCANS.get(str(ev.get("scan_id"))) == media
                           or media in self.recent("scanned", ev["device"], when, DAY))
        if ev["action"] == "usb_attach" and clean:
            self.remember("scanned", ev["device"], when, media, DAY)
        elif ev["action"] == "file_copy" and not clean and (
                media or ev.get("origin") == "usb" or self._tainted(ev, ev.get("source"))):
            self.remember("tainted", ev["device"], when, policy.plain_path(ev.get("object")), TAINT_WINDOW)

    def _check_virtual(self, ev, ctx):
        action, two = ev["action"], bool((ctx["approval"] or {}).get("approver2"))
        if action == "grant_privilege" and not two \
                and str(ev.get("group")).upper() in policy.PRIVILEGED_GROUPS:
            self.signal("핵심 관리 그룹 변경", 70, f"{ev.get('group')}에 {ev.get('object')} 추가. "
                        "두 사람의 승인이 필요함", "block")
        if action not in ("change_firewall", "vm_power_off"):
            return
        if self.recent("grouped", ev["account"], ev["when"], GROUP_WINDOW) and not two:
            self.signal("새 관리자의 기반 시설 변경", 70, "권한을 받은 지 24시간이 안 됨", "block")
        if not ctx["approval"]:
            self.signal("승인 없는 기반 시설 변경", 40, f"{action} {ev.get('object') or ''}", "hold")
        if action == "vm_power_off" and not two:
            names = set(self.recent("vm_off", ev["account"], ev["when"], VM_WINDOW))
            names.add(str(ev.get("object")))
            if len(names) >= VM_OFF:
                self.signal("가상 서버 대량 정지", 70, f"{VM_WINDOW}분에 {len(names)}대", "block")

    def _check_packages(self, ev, ctx):
        action, account, when = ev["action"], ev["account"], ev["when"]
        if action == "package_install" and ev.get("file_hash") not in policy.APPROVED_HASHES:
            self.signal("반입 승인 없는 패키지", 40, str(ev.get("object")), "hold")
        elif action == "file_read" and ev.get("contains") == "credentials" and (
                ev.get("parent") == "install_script"
                or self.recent("installs", account, when, INSTALL_WINDOW)):
            self.signal("설치 스크립트의 키 수집", 100, str(ev.get("object")), "block")
        elif action == "package_publish" and not ctx["approval"]:
            names = set(self.recent("published", account, when, PUBLISH_WINDOW))
            names.add(str(ev.get("object")))
            if len(names) >= PUBLISHES:
                self.signal("패키지 연속 배포", 40, f"1시간에 {len(names)}개", "hold")

    def _check_route(self, ev, ctx, base):
        source, route = ev.get("src_host"), base.get("route")
        if not source or not route or source == route or ev["target"] == route:
            return
        if ctx["critical"]:
            self.signal("지정 경로가 아닌 접속", 40, f"{source} 경유, 지정 경로 {route}", "hold")
        else:
            self.signal("평소와 다른 경유지", 20, f"{source} 경유, 평소 {route}")

    def _check_deploy(self, ev, ctx):
        digest = ev.get("file_hash")
        if not ctx["approval"] or digest not in policy.APPROVED_HASHES:
            self.signal("승인되지 않은 배포", 70, f"파일 {ev.get('object')}", "block")
        elif ev.get("scope") == "all" and digest not in self.state.get("piloted", []):
            self.signal("시험 배포 없는 전체 배포", 40, f"파일 {ev.get('object')}", "hold")

    def observe(self, ev, ctx, result):
        action, account, when = ev["action"], ev["account"], ev["when"]
        if action in ("logout", "login_failed"):
            return
        self.remember("speed", account, when, action, 1)
        if action == "remote_access":
            # 막힌 시도도 스캔으로 센다.
            self.remember("moves", account, when, ev["target"], SCAN_WINDOW)
            if ev["target"] not in policy.profile(account)["servers"] and not ctx["approval"]:
                self.remember("new_servers", account, when, ev["target"], CREDENTIAL_WINDOW)
        # 아래도 막힌 시도까지 센다. 보류된 뒤 다른 방법으로 이어 가는 것을 놓치지 않기 위해서다.
        name = str(ev.get("object"))
        self._track_usb(ev)
        if action == "device_attach" and KEYBOARD.search(f"{name} {ev.get('device_class')}"):
            self.remember("keyboards", ev["device"], when, 1, 5)
        if action == "package_install" and result != "성공":
            self.remember("refused", ev["target"], when, VERSION.sub("", name), MONTH)
        if action == "net_connect" and ev.get("dest") not in policy.APPROVED_DESTS:
            self.remember("connects", f"{ev['device']}|{ev.get('dest')}", when, 1, DAY)
        elif action == "shadow_copy" and not ctx["approval"]:
            self.remember("shadows", f"{account}|{ev['target']}", when, name, SHADOW_WINDOW)
        elif action == "vm_power_off":
            self.remember("vm_off", account, when, name, VM_WINDOW)
        elif action == "usb_attach":
            self.remember("usb", ev["device"], when, str(ev.get("media_id")), USB_WINDOW)
        elif action == "package_install" and ev.get("runs_script") is True:
            self.remember("installs", account, when, name, INSTALL_WINDOW)
        elif action == "package_publish":
            self.remember("published", account, when, name, PUBLISH_WINDOW)
        command = self._discovery(ev)
        if command:
            table = self.state.setdefault("commands", {}).setdefault(account, {})
            now, old = when.isoformat(), (when - timedelta(minutes=MONTH)).isoformat()
            for gone in [n for n, (_, last) in table.items() if last < old]:
                del table[gone]
            table[command] = [table.get(command, [now])[0], now]
        if result != "성공":
            return
        if action == "grant_privilege" and str(ev.get("group")).upper() in policy.PRIVILEGED_GROUPS:
            self.remember("grouped", name, when, ev["group"], GROUP_WINDOW)
        if action == "file_read" and ev.get("contains") == "credentials":
            self.remember("credentials", account, when, ev.get("object"), CREDENTIAL_WINDOW)
            self.state.setdefault("new_servers", {}).pop(account, None)
        if action == "deploy_file" and ev.get("scope") == "pilot":
            self.state["piloted"] = (self.state.get("piloted", []) + [ev["file_hash"]])[-100:]


TURRET = Watchtower
