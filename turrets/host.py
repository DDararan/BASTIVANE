"""포탑 하나를 독립 프로세스로 실행한다. 요새 서버가 켜며 직접 실행하지 않는다.

    python -B turrets/host.py <module>

표준 입력으로 요청을 한 줄(JSON)씩 받고 표준 출력으로 답한다. 네트워크는 쓰지 않는다.
요새가 종료되어 입력이 닫히면 함께 종료한다.
"""
import json
import os
import signal
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[0] = str(ROOT)

import offline  # noqa: E402
import turrets  # noqa: E402
from turrets.base import decode  # noqa: E402


def main():
    # 종료는 요새가 결정한다. 터미널의 Ctrl+C나 서비스 종료 신호에 먼저 꺼지지 않는다.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    out = os.fdopen(os.dup(1), "w", encoding="utf-8", newline="\n")
    os.dup2(2, 1)   # 포탑이 print를 써도 통신이 깨지지 않게 한다.
    offline.install()

    turret, saved = None, "{}"
    for line in sys.stdin.buffer:
        request = json.loads(line)
        reply = {"id": request["id"]}
        try:
            op = request["op"]
            if op == "init":
                turret = turrets.create(sys.argv[1], request["state"])
            elif op == "inspect":
                reply["signals"] = turret.inspect(decode(request["ev"]), request["ctx"])
            elif op == "observe":
                turret.observe(decode(request["ev"]), request["ctx"], request["result"])
            if op != "ping":
                saved = json.dumps(turret.state, ensure_ascii=True)
                reply["state"] = turret.state
        except Exception as e:  # 이벤트 하나 때문에 포탑이 죽지 않게 하고, 직전 상태로 되돌린다.
            reply = {"id": request["id"], "error": f"{type(e).__name__}: {e}"[:300]}
            if turret is not None:
                turret.state = json.loads(saved)
        out.write(json.dumps(reply, ensure_ascii=True) + "\n")
        out.flush()


if __name__ == "__main__":
    main()
