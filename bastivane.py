"""BASTIVANE(바스티베인) 방어 프로그램 - 요새 서버 (상주형).

포탑(turrets/)을 각각 별도 프로세스로 켜고 감시하며, 죽으면 다시 살린다.
live/events.log에 추가되는 이벤트를 계속 감시하며 즉시 판정한다.
계정 잠금, 누적 조회량, 읽은 위치를 live/state.json에 저장하므로
강제 종료 후 다시 켜도 이어서 동작한다.
"""
import argparse
import hashlib
import json
import os
import signal
import sys
import time
from datetime import datetime
from pathlib import Path

import offline
from bastivane_turrets import ProcessTurrets
from bastivane_engine import PROGRAM_NAME, STATE_VERSION, DefenseEngine, format_record

LIVE = Path(__file__).resolve().parent / "live"

# 다시 켜도 해결되지 않는 오류. systemd가 이 코드에는 재시작하지 않는다.
EXIT_DO_NOT_RESTART = 2

EMPTY_DIGEST = hashlib.sha256().hexdigest()
RECHECK_SECONDS = 60   # 변화가 없어 보여도 읽은 구간을 다시 검사하는 주기


def lock_single_instance(path):
    """중복 실행 방지. OS 잠금이라 강제 종료되어도 자동으로 풀린다."""
    f = open(path, "a+b")
    try:
        f.seek(0)
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        return None
    return f


class Daemon:
    def __init__(self, live, clock=datetime.now, turrets=None):
        self.clock = clock            # 수신 시각을 재는 시계. None이면 이벤트 시각을 믿는다.
        self.events_path = live / "events.log"
        self.log_path = live / "defense.log"
        self.state_path = live / "state.json"
        self.engine = DefenseEngine(turrets=turrets)
        self.offset = 0
        self.digest = EMPTY_DIGEST    # 읽은 구간 [0, offset)의 SHA-256
        self.stamp, self.checked_at, self.missing = None, 0.0, False
        self.overdue = set()          # 이미 경보한 기록 끊김
        # 상태 파일이 손상됐으면 예외로 중단한다. 빈 상태로 시작하면 잠금이 풀리기 때문이다.
        if self.state_path.exists():
            state = json.loads(self.state_path.read_text(encoding="utf-8"))
            version = state.get("version", 1)
            if version not in range(1, STATE_VERSION + 1):
                raise ValueError(f"지원하지 않는 상태 버전: {version}")
            self.engine.load_state(state["engine"], version)
            self.digest = state["digest"] if version > 1 else None
            self.offset = state["offset"]

    def save(self):
        """임시 파일에 쓰고 교체해, 저장 도중 꺼져도 이전 상태가 남게 한다."""
        tmp = self.state_path.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"version": STATE_VERSION, "offset": self.offset,
                       "digest": self.digest, "engine": self.engine.dump_state()},
                      f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        for attempt in range(5):
            try:
                os.replace(tmp, self.state_path)
                return
            except PermissionError:  # Windows에서 다른 프로그램이 잠시 열고 있는 경우
                if attempt == 4:
                    raise
                time.sleep(0.1)

    def log(self, text):
        print(text, flush=True)
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(text + "\n")

    def notice(self, text):
        self.log(f"--- {datetime.now():%Y-%m-%d %H:%M:%S} {text}")

    def judge(self, line):
        try:
            received_at = self.clock() if self.clock else None
            return format_record(self.engine.handle(json.loads(line), received_at))
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as e:
            # 이상한 입력 하나로 방어가 멈추면 안 된다. 판단할 수 없으면 거부한다.
            return f"[INVALID ] 결과=실패 | 판단할 수 없는 이벤트 거부: {type(e).__name__}: {e}"

    def poll(self):
        """이미 읽은 구간이 그대로인지 확인하고, 새로 추가된 완성된 줄을 모두 처리"""
        if not self.events_path.exists():
            if self.offset and not self.missing:
                self.notice("경고: 이벤트 로그가 사라짐 (삭제 또는 변조 의심)")
                self.missing = True
            return
        self.missing = False
        with open(self.events_path, "rb") as f:
            st = os.fstat(f.fileno())
            stamp = (st.st_mtime_ns, st.st_size, st.st_ino)
            # 바뀐 흔적이 없으면 건너뛴다. 수정 시각은 위조할 수 있어 주기적으로는 꼭 확인한다.
            if stamp == self.stamp and time.monotonic() - self.checked_at < RECHECK_SECONDS:
                return

            hasher = self.verify_prefix(f)
            for line in f:
                if not line.endswith(b"\n"):
                    break  # 아직 쓰는 중인 줄은 다음에 처리
                if line.strip():
                    self.log(self.judge(line))
                # 로그를 먼저 쓰고 상태를 저장한다. 그 사이에 꺼지면 같은 이벤트를
                # 다시 판정해 로그가 중복될 수는 있어도 누락되지는 않는다.
                hasher.update(line)
                self.offset += len(line)
                self.digest = hasher.hexdigest()
                self.save()
            self.stamp, self.checked_at = stamp, time.monotonic()

    def check_overdue(self):
        """와야 할 기록이 끊기면 한 번 경보한다. 가상 시계로는 판단할 수 없다."""
        if self.clock is None:
            return
        current = set(self.engine.overdue(self.clock()))
        for text in sorted(current - self.overdue):
            self.notice(f"경보: {text}. 장애가 아니면 방어 무력화일 수 있음")
        self.overdue = current

    def verify_prefix(self, f):
        """읽은 구간의 해시를 대조. 다르면 경고하고, 누락이 없도록 처음부터 다시 읽는다."""
        hasher, left = hashlib.sha256(), self.offset
        while left:
            chunk = f.read(min(left, 1 << 20))
            if not chunk:
                break
            hasher.update(chunk)
            left -= len(chunk)
        if left:
            problem = "이벤트 로그가 줄어듦 (교체 또는 변조 의심)"
        elif self.digest is None:
            self.notice("이전 버전 상태를 변환함. 이미 읽은 구간의 변조 여부는 지금부터 확인함")
            self.digest = hasher.hexdigest()
            self.save()
            return hasher
        elif hasher.hexdigest() != self.digest:
            problem = "이미 읽은 이벤트 로그의 내용이 바뀜 (교체 또는 변조 의심)"
        else:
            return hasher
        self.notice(f"경고: {problem}. 처음부터 다시 읽음")
        f.seek(0)
        self.offset, self.digest = 0, EMPTY_DIGEST
        self.save()
        return hashlib.sha256()


def main():
    parser = argparse.ArgumentParser(description=f"{PROGRAM_NAME} 상주형 방어 프로그램")
    parser.add_argument("--interval", type=float, default=0.5, help="확인 주기(초)")
    parser.add_argument("--data-dir", type=Path, default=LIVE,
                        help="로그와 상태를 둘 폴더 (기본: 프로그램 옆 live)")
    parser.add_argument("--sim-clock", action="store_true",
                        help="시험용: 시각 조작을 검사하지 않고 이벤트에 적힌 시각을 믿음")
    parser.add_argument("--unlock", metavar="ACCOUNT",
                        help="계정 잠금을 풀고 종료 (상주 프로그램을 끈 상태에서 실행)")
    args = parser.parse_args()
    if args.interval <= 0:
        parser.error("--interval은 0보다 커야 합니다")

    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    offline.install()
    data = args.data_dir
    data.mkdir(parents=True, exist_ok=True)
    lock = lock_single_instance(data / "daemon.lock")
    if lock is None:
        print(f"{PROGRAM_NAME}: 이미 실행 중입니다.", file=sys.stderr)
        return EXIT_DO_NOT_RESTART

    try:
        turrets = ProcessTurrets()
        daemon = Daemon(data, None if args.sim_clock else datetime.now, turrets)
    except (ValueError, KeyError, TypeError, AttributeError) as e:
        print(f"{PROGRAM_NAME}: 상태 파일이 손상되어 시작하지 않습니다: {data / 'state.json'} ({e})",
              file=sys.stderr)
        return EXIT_DO_NOT_RESTART

    if args.unlock:
        if args.unlock not in (daemon.engine.locked_accounts | daemon.engine.auth_locked
                               | daemon.engine.restricted_accounts):
            print(f"잠긴 계정이 아닙니다: {args.unlock}")
            return 1
        daemon.engine.unlock(args.unlock)
        daemon.save()
        daemon.notice(f"담당자가 계정 잠금 해제: {args.unlock}")
        return 0

    signal.signal(signal.SIGTERM, signal.default_int_handler)
    engine = daemon.engine
    locked = ", ".join(sorted(engine.locked_accounts)
                       + [f"{a}(등록 단말 제외)" for a in
                          sorted(engine.restricted_accounts - engine.locked_accounts)]) or "없음"
    daemon.notice(f"{PROGRAM_NAME} 상주 시작 (PID {os.getpid()}, 잠긴 계정: {locked})")
    if args.sim_clock:
        daemon.notice("주의: 시험용 가상 시계 사용 중. 시각 조작을 검사하지 않음")
    turrets.notify = daemon.notice
    try:
        turrets.start()
        while True:
            daemon.poll()
            daemon.check_overdue()
            turrets.check()
            time.sleep(args.interval)
    except KeyboardInterrupt:
        daemon.notice(f"{PROGRAM_NAME} 상주 종료")
    finally:
        turrets.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
