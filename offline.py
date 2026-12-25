"""BASTIVANE(바스티베인) - 인터넷 단절을 가정하는 오프라인 가드 (공용)

네트워크와 외부 프로그램 실행을 막는다. 요새 서버가 자기 포탑을 켜는 명령만
allow_child()로 미리 등록해 예외로 둔다. 포탑 프로세스 안에서는 예외가 없다.
"""
import subprocess
import sys

FORBIDDEN_EVENTS = ("socket.", "urllib.", "http.", "ftplib.", "smtplib.",
                    "subprocess.", "os.system", "os.startfile", "os.exec",
                    "os.spawn", "os.posix_spawn", "ctypes.")

external_calls = []
_children = []


def allow_child(command):
    """정확히 이 명령만 실행을 허용"""
    _children.extend([list(command), subprocess.list2cmdline(command)])


def offline_guard(event, args):
    """네트워크/외부 프로세스 시도를 기록하고 즉시 중단"""
    if event.startswith(FORBIDDEN_EVENTS):
        if event == "subprocess.Popen" and (
                list(args[1]) if isinstance(args[1], (list, tuple)) else args[1]) in _children:
            return
        external_calls.append(event)
        raise RuntimeError(f"오프라인 위반: {event}")


def install():
    sys.addaudithook(offline_guard)
