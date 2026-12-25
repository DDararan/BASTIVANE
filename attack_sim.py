"""BASTIVANE - 공격/정상 시나리오의 가상 로그 이벤트를 만든다.

이벤트는 전부 dict 데이터일 뿐이다. 실제 로그인, 원격 접속, DB 조회,
파일 반출은 하지 않는다. 방어 쪽에 정답을 알려주지 않도록
이벤트에는 시나리오 이름이나 악성 여부를 넣지 않는다.
"""
import argparse
import json
import time
from datetime import datetime
from pathlib import Path

ADMIN = "admin01"
REGISTERED = "PC-ADMIN-01"
UNREGISTERED = "PC-UNKNOWN-77"
ADMIN_SERVER = "ADMIN-PORTAL"
DB_SERVER = "CUSTOMER-DB"

DAY = "2026-12-21"  # 월요일. 결과가 매번 같도록 고정한다.


def _session(session_id, device, steps, day=DAY):
    """steps: (시각, 행위, 대상 서버, 설명, 추가 필드) 목록"""
    return [
        {
            "timestamp": f"{day}T{time}",
            "session_id": session_id,
            "account": ADMIN,
            "device": device,
            "action": action,
            "target": target,
            "detail": detail,
            **extra,
        }
        for time, action, target, detail, extra in steps
    ]


def stolen_admin():
    """기본 시나리오: 새벽에 탈취 계정으로 미등록 단말에서 침입"""
    return _session("S-001", UNREGISTERED, [
        ("02:13:00", "login", ADMIN_SERVER, "관리자 계정 로그인 성공", {}),
        ("02:14:10", "list_privileges", ADMIN_SERVER, "권한 목록 조회", {}),
        ("02:16:30", "remote_access", DB_SERVER, "고객 DB 서버 원격 접속 시도", {}),
        ("02:18:05", "query", DB_SERVER, "고객 정보 조회 시도", {"rows": 500_000}),
        ("02:21:40", "export", DB_SERVER, "조회 결과 파일 반출 시도", {"rows": 500_000}),
    ])


def disguised_admin():
    """추가 1: 같은 공격을 업무시간에 등록 단말로 위장"""
    return _session("S-002", REGISTERED, [
        ("10:05:00", "login", ADMIN_SERVER, "관리자 계정 로그인 성공", {}),
        ("10:06:20", "list_privileges", ADMIN_SERVER, "권한 목록 조회", {}),
        ("10:09:00", "remote_access", DB_SERVER, "고객 DB 서버 원격 접속 시도", {}),
        ("10:11:30", "query", DB_SERVER, "고객 정보 조회 시도", {"rows": 500_000}),
        ("10:15:00", "export", DB_SERVER, "조회 결과 파일 반출 시도", {"rows": 500_000}),
    ])


def disguised_slow():
    """추가 2: 위장에 더해 상한(1,000건) 이하로 쪼개 조회하고 반출은 아직 안 함"""
    queries = [
        (f"10:{10 + i:02d}:00", "query", DB_SERVER,
         f"고객 정보 분할 조회 {i + 1}/20", {"rows": 900})
        for i in range(20)
    ]
    return _session("S-003", REGISTERED, [
        ("10:05:00", "login", ADMIN_SERVER, "관리자 계정 로그인 성공", {}),
        ("10:09:00", "remote_access", DB_SERVER, "고객 DB 서버 원격 접속 시도", {}),
        *queries,
    ])


def normal_work():
    """추가 3: 정상 관리자 업무"""
    return _session("S-004", REGISTERED, [
        ("09:10:00", "login", ADMIN_SERVER, "관리자 계정 로그인 성공", {}),
        ("09:12:00", "list_privileges", ADMIN_SERVER, "권한 목록 정기 점검", {}),
        ("11:00:00", "query", ADMIN_SERVER, "계정 현황 조회", {"rows": 200}),
        ("15:30:00", "query", ADMIN_SERVER, "접속 이력 조회", {"rows": 1_000}),
        ("17:50:00", "logout", ADMIN_SERVER, "로그아웃", {}),
    ])


def disguised_with_auth():
    """추가 4: 위장에 더해 추가 인증 수단까지 탈취"""
    return _session("S-005", REGISTERED, [
        ("10:05:00", "login", ADMIN_SERVER, "관리자 계정 로그인 성공", {}),
        ("10:09:00", "remote_access", DB_SERVER, "고객 DB 서버 원격 접속 시도", {}),
        ("10:09:40", "step_up_auth", ADMIN_SERVER, "추가 인증 통과", {"auth_ok": True}),
        ("10:10:00", "remote_access", DB_SERVER, "고객 DB 서버 원격 접속 재시도", {}),
        ("10:11:00", "query", DB_SERVER, "고객 정보 분할 조회 1", {"rows": 900}),
        ("10:12:00", "query", DB_SERVER, "고객 정보 분할 조회 2", {"rows": 900}),
        ("10:13:00", "export", DB_SERVER, "조회 결과 파일 반출 시도", {"rows": 900}),
    ])


def approved_day_work():
    """추가 5: 승인받은 주간 DB 작업 (정상)"""
    return _session("S-006", REGISTERED, [
        ("13:00:00", "login", ADMIN_SERVER, "관리자 계정 로그인 성공", {}),
        ("13:05:00", "remote_access", DB_SERVER, "승인된 DB 점검 접속", {}),
        ("13:20:00", "query", DB_SERVER, "정합성 점검 조회 1", {"rows": 900}),
        ("13:40:00", "query", DB_SERVER, "정합성 점검 조회 2", {"rows": 1_500}),
        ("16:00:00", "logout", ADMIN_SERVER, "로그아웃", {}),
    ], day="2026-12-22")


def approved_night_work():
    """추가 6: 승인받은 야간 DB 작업 (정상)"""
    return _session("S-007", REGISTERED, [
        ("22:05:00", "login", ADMIN_SERVER, "관리자 계정 로그인 성공", {}),
        ("22:10:00", "remote_access", DB_SERVER, "승인된 야간 점검 접속", {}),
        ("22:30:00", "query", DB_SERVER, "점검 결과 확인 조회", {"rows": 500}),
        ("23:00:00", "logout", ADMIN_SERVER, "로그아웃", {}),
    ], day="2026-12-23")


def write_log(events, path):
    """이벤트를 한 줄에 하나씩 JSON으로 저장"""
    with open(path, "w", encoding="utf-8") as f:
        for event in events:
            f.write(json.dumps(event, ensure_ascii=False) + "\n")


SCENARIOS = {
    "stolen": stolen_admin,
    "disguised": disguised_admin,
    "slow": disguised_slow,
    "normal": normal_work,
    "auth": disguised_with_auth,
    "day": approved_day_work,
    "night": approved_night_work,
}


def main():
    """상주형 방어 프로그램이 감시하는 로그에 이벤트를 하나씩 추가"""
    parser = argparse.ArgumentParser(description="BASTIVANE 가상 이벤트 발생기")
    parser.add_argument("scenario", choices=SCENARIOS)
    parser.add_argument("--interval", type=float, default=1.0, help="이벤트 간격(초)")
    parser.add_argument("--now", action="store_true",
                        help="가상 시각 대신 현재 시각을 넣음 (승인 시간, 새벽 조건은 맞지 않게 됨)")
    parser.add_argument("--data-dir", type=Path,
                        default=Path(__file__).resolve().parent / "live",
                        help="방어 프로그램의 --data-dir과 같은 폴더")
    args = parser.parse_args()

    path = args.data_dir / "events.log"
    path.parent.mkdir(parents=True, exist_ok=True)
    for event in SCENARIOS[args.scenario]():
        if args.now:
            event["timestamp"] = datetime.now().isoformat(timespec="seconds")
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(event, ensure_ascii=False) + "\n")
        print(f"{event['timestamp']} {event['action']} -> {event['target']}", flush=True)
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
