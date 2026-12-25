"""BASTIVANE(바스티베인) - 요새와 포탑의 연결.

LocalTurrets   : 같은 프로세스에서 실행한다. 시험과 로그 재생에 쓴다.
ProcessTurrets : 포탑마다 별도 프로세스로 실행하고 감시한다. 상주형이 쓴다.
                 죽거나 응답이 없으면 보관해 둔 상태로 다시 켜고 같은 요청을 한 번 더 보낸다.
"""
import json
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path

import offline
import turrets
from bastivane_policy import ACTIONS, jsonable

HOST = Path(__file__).resolve().parent / "turrets" / "host.py"
REQUEST_SECONDS, START_SECONDS = 3, 15
HEARTBEAT_SECONDS = 2
MAX_RESTARTS, RESTART_WINDOW, RESTART_PAUSE = 5, 60, 30


class _Registry:
    def __init__(self, path=turrets.REGISTRY):
        self.path = Path(path)
        self.entries = {e["name"]: e for e in turrets.read_registry(self.path)}
        self.states = {}

    def title(self, name):
        return self.entries[name]["title"] if name in self.entries else name

    def knows(self, action):
        """행위가 기본 목록이나 어느 포탑의 감시 목록에 있는지"""
        return action in ACTIONS or any(action in e["actions"] for e in self.entries.values())

    def routed(self, action):
        return [n for n, e in self.entries.items() if "*" in e["actions"] or action in e["actions"]]

    def dump(self):
        return self.states

    def load(self, states):
        self.states = dict(states)


class LocalTurrets(_Registry):
    def __init__(self, path=turrets.REGISTRY):
        super().__init__(path)
        self.load({})

    def load(self, states):
        self.units = {n: turrets.create(e["module"], states.get(n) or None)
                      for n, e in self.entries.items()}
        self.extra = {n: s for n, s in states.items() if n not in self.units}

    def dump(self):
        return {**self.extra, **{n: t.state for n, t in self.units.items()}}

    def inspect(self, ev, ctx):
        """(신호 목록, 응답하지 못한 포탑 목록)"""
        signals, missing = [], []
        for name in self.routed(ev["action"]):
            try:
                signals += self.units[name].inspect(ev, ctx)
            except Exception as e:  # 포탑 하나의 오류가 나머지 판단을 막지 않는다.
                missing.append(f"{self.title(name)} ({type(e).__name__}: {e})")
        return signals, missing

    def observe(self, ev, ctx, result):
        for name in self.routed(ev["action"]):
            try:
                self.units[name].observe(ev, ctx, result)
            except Exception:  # 판정은 이미 끝났다. 상주형은 이 오류를 경보로 남긴다.
                pass


class _Process:
    """포탑 프로세스 하나와의 통신. 읽기와 쓰기를 별도 스레드에 맡겨 멈춘 포탑에 끌려가지 않는다."""

    def __init__(self, module):
        command = [sys.executable, "-B", str(HOST), module]
        offline.allow_child(command)
        self.proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.inbox, self.outbox, self.last_id = queue.Queue(), queue.Queue(), 0
        self.seen = time.monotonic()
        for work in (self._read, self._write):
            threading.Thread(target=work, daemon=True).start()

    def _read(self):
        try:
            for line in self.proc.stdout:
                self.inbox.put(json.loads(line))
        except (OSError, ValueError):
            pass
        self.inbox.put(None)

    def _write(self):
        try:
            while (line := self.outbox.get()) is not None:
                self.proc.stdin.write(line)
                self.proc.stdin.flush()
            self.proc.stdin.close()
        except (OSError, ValueError):
            pass

    def send(self, op, **fields):
        self.last_id += 1
        message = json.dumps({"id": self.last_id, "op": op, **fields}, ensure_ascii=True)
        self.outbox.put(message.encode() + b"\n")

    def receive(self, seconds):
        """마지막 요청의 답. 죽었거나 시간이 지나면 None"""
        deadline = time.monotonic() + seconds
        while True:
            try:
                reply = self.inbox.get(timeout=max(0, deadline - time.monotonic()))
            except queue.Empty:
                return None
            if reply is None:
                return None
            if reply.get("id") == self.last_id:
                self.seen = time.monotonic()
                return reply

    def stop(self, wait=0):
        self.outbox.put(None)
        try:
            self.proc.wait(wait)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()


class ProcessTurrets(_Registry):
    def __init__(self, path=turrets.REGISTRY, notify=print):
        super().__init__(path)
        self.notify = notify
        self.units, self.restarts, self.paused = {}, {}, {}
        self.stamp = self._stamp()

    def _stamp(self):
        try:
            return self.path.stat().st_mtime_ns
        except OSError:
            return None

    # --- 실행과 복구 -----------------------------------------------------
    def start(self):
        for name in self.entries:
            self.units[name] = self._launch(name)
        for name in self.entries:
            self._finish_start(name)

    def _launch(self, name):
        unit = _Process(self.entries[name]["module"])
        unit.send("init", state=self.states.get(name) or None)
        return unit

    def _finish_start(self, name):
        reply = self.units[name].receive(START_SECONDS)
        if reply and "error" not in reply:
            self.notify(f"포탑 {self.title(name)} 가동 (PID {self.units[name].proc.pid})")
            return True
        self.units[name].stop()
        reason = reply["error"] if reply else "응답 없음"
        self.notify(f"경보: 포탑 {self.title(name)}이(가) 켜지지 않음 ({reason})")
        return False

    def _alive(self, name):
        return name in self.units and self.units[name].proc.poll() is None

    def _restart(self, name, reason):
        now = time.monotonic()
        if now < self.paused.get(name, 0):
            return False
        recent = [t for t in self.restarts.get(name, []) if now - t < RESTART_WINDOW] + [now]
        self.restarts[name] = recent
        if len(recent) > MAX_RESTARTS:
            self.paused[name], self.restarts[name] = now + RESTART_PAUSE, []
            self.notify(f"경보: 포탑 {self.title(name)} 재시작 실패가 반복됨. "
                        f"{RESTART_PAUSE}초 뒤 다시 시도. 그동안 민감 요청은 보류")
            return False
        self.notify(f"경보: 포탑 {self.title(name)} 중단 ({reason}). 다시 켜는 중")
        if name in self.units:
            self.units[name].stop()
        self.units[name] = self._launch(name)
        return self._finish_start(name)

    def check(self):
        """요새 서버가 주기적으로 부른다. 등록 목록의 변화와 포탑의 생존을 확인한다."""
        self._reload()
        for name in self.entries:
            if not self._alive(name):
                self._restart(name, "프로세스 종료")
            elif time.monotonic() - self.units[name].seen > HEARTBEAT_SECONDS:
                self.units[name].send("ping")
                if self.units[name].receive(REQUEST_SECONDS) is None:
                    self._restart(name, "생존 신호 없음")

    def _reload(self):
        stamp = self._stamp()
        if stamp == self.stamp:
            return
        self.stamp = stamp
        try:
            entries = {e["name"]: e for e in turrets.read_registry(self.path)}
        except (OSError, ValueError, KeyError, TypeError) as e:
            self.notify(f"경보: 포탑 등록 목록을 읽을 수 없어 기존 포탑을 유지함 ({e})")
            return
        for name in self.entries:
            if entries.get(name) != self.entries[name]:
                self.notify(f"경보: 포탑 {self.title(name)}의 등록이 바뀌거나 빠짐. "
                            "방어 약화를 막기 위해 요새를 다시 켤 때까지 그대로 유지함")
        for name, entry in entries.items():
            if name not in self.entries:
                self.entries[name] = entry
                self.units[name] = self._launch(name)
                self._finish_start(name)

    def close(self):
        for unit in self.units.values():
            unit.outbox.put(None)
        for unit in self.units.values():
            unit.stop(wait=2)

    # --- 요청 ------------------------------------------------------------
    def _ask(self, op, action, **fields):
        """관련 포탑에 동시에 묻고 답을 모은다. ({이름: 답}, {이름: 실패 이유})"""
        names = self.routed(action)
        sent = [n for n in names if self._alive(n)]
        for name in sent:
            self.units[name].send(op, **fields)
        replies = {n: self.units[n].receive(REQUEST_SECONDS) for n in sent}
        failed = {}
        for name in names:
            reply = replies.get(name)
            if reply is None and self._restart(name, "요청 처리 중 응답 없음"):
                self.units[name].send(op, **fields)
                reply = self.units[name].receive(REQUEST_SECONDS)
            if reply is None or "error" in reply:
                failed[name] = reply["error"] if reply else "응답 없음"
                self.notify(f"경보: 포탑 {self.title(name)}이(가) 판단하지 못함 ({failed[name]})")
                replies.pop(name, None)
            else:
                self.states[name], replies[name] = reply["state"], reply
        return replies, failed

    def inspect(self, ev, ctx):
        replies, failed = self._ask("inspect", ev["action"], ev=jsonable(ev), ctx=ctx)
        signals = [s for name in self.entries if name in replies for s in replies[name]["signals"]]
        return signals, [f"{self.title(n)} ({why})" for n, why in failed.items()]

    def observe(self, ev, ctx, result):
        self._ask("observe", ev["action"], ev=jsonable(ev), ctx=ctx, result=result)
