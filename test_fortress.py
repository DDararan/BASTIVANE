"""BASTIVANE(바스티베인) - 요새 서버 통합 테스트. 실행: python -B test_fortress.py

임시 폴더에 복사본을 만들어 실제 프로세스로 켜고, 포탑을 죽이거나 추가해 본다. 약 20초.
"""
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent


class Fortress:
    """복사본 하나와 그 안에서 도는 요새 서버"""

    def __init__(self, without=()):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.dir, self.data = Path(self.tmp.name) / "app", Path(self.tmp.name) / "data"
        (self.dir / "turrets").mkdir(parents=True)
        for path in [*ROOT.glob("*.py"), *ROOT.glob("turrets/*.*")]:
            if path.stem not in without:
                shutil.copy(path, self.dir / path.relative_to(ROOT))
        self.registry = self.dir / "turrets" / "registry.json"
        self.full = json.loads(self.registry.read_text(encoding="utf-8"))
        self.write_registry([e for e in self.full["turrets"] if e["name"] not in without])
        self.count, self.proc = len(self.full["turrets"]) - len(without), None

    def write_registry(self, entries):
        self.registry.write_text(json.dumps({"turrets": entries}, ensure_ascii=False),
                                 encoding="utf-8")

    def start(self):
        before = self.log().count("가동")
        self.proc = subprocess.Popen(
            [sys.executable, "-B", "bastivane.py", "--sim-clock", "--interval", "0.05",
             "--data-dir", str(self.data)], cwd=self.dir, stdout=subprocess.DEVNULL)
        self.wait(lambda: self.log().count("가동") >= before + self.count)
        return self

    def log(self):
        path = self.data / "defense.log"
        return path.read_text(encoding="utf-8") if path.exists() else ""

    def wait(self, ready, seconds=25):
        end = time.time() + seconds
        while not ready():
            if time.time() > end:
                raise AssertionError("시간 초과\n" + self.log()[-3000:])
            time.sleep(0.05)

    def pids(self):
        """포탑 이름 -> 가장 최근 PID"""
        return dict(re.findall(r"포탑 (\S.*?) 가동 \(PID (\d+)\)", self.log()))

    def send(self, *steps, sid="s", rows=None):
        """steps: (시각, 행위, 서버). 이벤트마다 판정 한 줄을 기다려 반환한다."""
        found = []
        for when, action, target in steps:
            event = {"timestamp": f"2026-12-22T{when}", "session_id": sid, "account": "admin01",
                     "device": "PC-ADMIN-01", "action": action, "target": target, "detail": ""}
            if rows is not None and action in ("query", "export"):
                event["rows"] = rows
            with open(self.data / "events.log", "a", encoding="utf-8") as f:
                f.write(json.dumps(event) + "\n")
            line = re.compile(rf"^2026-12-22T{when} \[(\w+) *\].*\| {sid} ", re.M)
            self.wait(lambda: line.search(self.log()))
            found.append(line.search(self.log()).group(1))
        return found

    def stop(self):
        if self.proc:
            self.proc.kill()
            self.proc.wait()
        self.tmp.cleanup()


def kill(pid):
    os.kill(int(pid), signal.SIGTERM if os.name == "nt" else signal.SIGKILL)


def alive(pid):
    if os.name == "nt":
        out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True).stdout
        return str(pid).encode() in out
    try:
        os.kill(int(pid), 0)
        return True
    except OSError:
        return False


def killed_turret_recovers():
    f = Fortress().start()
    try:
        assert f.send(("13:00:00", "login", "ADMIN-PORTAL"),
                      ("13:01:00", "query", "CUSTOMER-DB"), rows=2_900) == ["ALLOW", "ALLOW"]
        before = f.pids()
        kill(before["금고지기"])
        # 죽은 직후의 요청도 처리되고, 되살아난 포탑은 앞서 조회한 2,900건을 기억한다.
        assert f.send(("13:02:00", "query", "CUSTOMER-DB"), rows=200) == ["HOLD"]
        assert "CHG-1001 누적 3,100건" in f.log(), f.log()
        after = f.pids()
        assert after["금고지기"] != before["금고지기"]
        assert {n: p for n, p in after.items() if n != "금고지기"} == {
            n: p for n, p in before.items() if n != "금고지기"}, "다른 포탑은 그대로여야 함"
        # 이벤트가 없어도 생존 확인만으로 살려낸다.
        kill(after["방패"])
        f.wait(lambda: f.pids()["방패"] != after["방패"])
        # 요새가 강제 종료되면 포탑도 남지 않는다.
        last = f.pids()
        f.proc.kill()
        f.proc.wait()
        f.wait(lambda: not any(map(alive, last.values())))
    finally:
        f.stop()


def turret_added_while_running():
    f = Fortress(without=("sentinel",)).start()
    try:
        before, main = f.pids(), f.proc.pid
        f.send(("13:00:00", "login", "ADMIN-PORTAL"))
        assert "파수꾼" not in f.log()
        shutil.copy(ROOT / "turrets" / "sentinel.py", f.dir / "turrets")
        (f.dir / "turrets" / "falcon.py").write_text(
            "from .base import Turret\n\n\nclass Falcon(Turret):\n    name = 'falcon'\n\n"
            "    def check(self, ev, ctx):\n        self.signal('드론 비행', 70, '시험', 'block')\n\n\n"
            "TURRET = Falcon\n", encoding="utf-8")
        assert f.send(("13:01:00", "drone_flight", "ADMIN-PORTAL")) == ["HOLD"]   # 모르는 행위
        f.write_registry(f.full["turrets"] + [
            {"name": "falcon", "title": "매", "module": "falcon", "actions": ["drone_flight"]}])
        f.wait(lambda: {"파수꾼", "매"} <= set(f.pids()))
        assert f.send(("13:02:00", "drone_flight", "ADMIN-PORTAL")) == ["BLOCK"]
        assert "[매] +70 드론 비행" in f.log()
        assert {n: f.pids()[n] for n in before} == before and f.proc.pid == main
        assert f.proc.poll() is None
        # 등록을 지워 포탑을 끄려는 시도는 경보만 남기고 따르지 않는다.
        f.write_registry([])
        f.wait(lambda: "등록이 바뀌거나 빠짐" in f.log())
        assert alive(f.pids()["금고지기"])
        f.registry.write_text("{broken", encoding="utf-8")
        f.wait(lambda: "등록 목록을 읽을 수 없어" in f.log())
        assert alive(f.pids()["금고지기"])
    finally:
        f.stop()


def bad_turrets_do_not_stop_fortress():
    """멈추는 포탑과 켜지지 않는 포탑이 있어도 나머지는 계속 판단한다."""
    f = Fortress()
    turrets = f.dir / "turrets"
    (turrets / "sleeper.py").write_text(
        "import time\nfrom .base import Turret\n\n\nclass Sleeper(Turret):\n"
        "    def check(self, ev, ctx):\n        time.sleep(60)\n\n\nTURRET = Sleeper\n",
        encoding="utf-8")
    (turrets / "broken.py").write_text("raise ImportError('x')\n", encoding="utf-8")
    f.write_registry(f.full["turrets"] + [
        {"name": n, "title": n, "module": n, "actions": ["query"]} for n in ("sleeper", "broken")])
    f.count += 1
    try:
        f.start()
        assert f.send(("13:00:00", "login", "ADMIN-PORTAL")) == ["ALLOW"]
        assert f.send(("13:01:00", "query", "CUSTOMER-DB"), rows=10) == ["HOLD"]   # 민감: 보류
        assert "포탑 응답 없음" in f.log()
        assert f.send(("13:02:00", "delete_log", "ADMIN-PORTAL")) == ["BLOCK"]
    finally:
        f.stop()


def state_survives_restart():
    f = Fortress().start()
    try:
        f.send(("13:00:00", "login", "ADMIN-PORTAL"), ("13:01:00", "query", "CUSTOMER-DB"),
               rows=2_900)
        f.proc.kill()
        f.proc.wait()
        f.start()
        assert f.send(("13:02:00", "query", "CUSTOMER-DB"), rows=200) == ["HOLD"]
        assert f.send(("13:03:00", "delete_log", "ADMIN-PORTAL")) == ["BLOCK"]
        f.proc.kill()
        f.proc.wait()
        f.start()
        assert f.send(("13:04:00", "login", "ADMIN-PORTAL"), sid="new") == ["REJECTED"]
    finally:
        f.stop()


class GuardTest(unittest.TestCase):
    def test_only_own_turrets_may_start(self):
        code = ("import offline, socket, subprocess, sys\n"
                "from bastivane_turrets import ProcessTurrets\n"
                "offline.install()\nt = ProcessTurrets()\nt.start()\n"
                "assert len(t.units) >= 6 and not offline.external_calls\nt.close()\n"
                "for f in (lambda: subprocess.run([sys.executable, '-c', '1']),\n"
                "          lambda: socket.create_connection(('127.0.0.1', 9), 1)):\n"
                "    try:\n        f()\n    except RuntimeError:\n        continue\n"
                "    raise SystemExit('막지 못함')\nprint('OK')\n")
        env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
        out = subprocess.run([sys.executable, "-B", "-c", code], cwd=ROOT, capture_output=True,
                             env=env, timeout=40)
        self.assertTrue(out.stdout.decode().rstrip().endswith("OK"), out.stderr.decode())


class FortressTest(unittest.TestCase):
    def test_running_fortress(self):
        cases = (killed_turret_recovers, turret_added_while_running,
                 bad_turrets_do_not_stop_fortress, state_survives_restart)
        with ThreadPoolExecutor(2) as pool:
            runs = {case.__name__: pool.submit(case) for case in cases}
        for name, run in runs.items():
            with self.subTest(name):
                run.result()


if __name__ == "__main__":
    unittest.main()
