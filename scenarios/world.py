"""방어 쪽이 미리 알고 있다고 가정하는 자료. 계정, 서버, 달력, 발급 기록.

엔진이 아직 쓰지 않는 항목(status, type, copy_of 등)도 있다. 해당 방어를 구현할 때 사용한다.
"""


def _account(devices, servers, hours=(9, 18), max_rows=1_000, **extra):
    return {"work_hours": hours, "devices": set(devices), "servers": set(servers),
            "max_rows": max_rows, "type": "human", "status": "active", **extra}


ACCOUNTS = {
    "admin01": _account(["PC-ADMIN-01"], ["ADMIN-PORTAL"], role="관리자", route="JUMP-01",
                        location="본사A"),
    "ops01": _account(["PC-OPS-01", "PC-OPS-02"],
                      ["ADMIN-PORTAL", "JUMP-01", "WAS-01", "WAS-02"], role="서버 운영",
                      route="JUMP-01", location="본사A"),
    "dba01": _account(["PC-DBA-01"], ["ADMIN-PORTAL", "JUMP-01", "CUSTOMER-DB", "BACKUP-DB"],
                      role="DB 관리", route="JUMP-01", location="본사A"),
    "sec01": _account(["PC-SEC-01"], ["ADMIN-PORTAL", "FDS-CONSOLE", "LOG-SVR"], role="보안"),
    "deploy01": _account(["PC-DEP-01"], ["ADMIN-PORTAL", "DEPLOY-SVR"], role="배포"),
    "cs01": _account(["PC-CS-01"], ["ADMIN-PORTAL", "CRM-APP"], role="상담"),
    "cs02": _account(["PC-CS-02"], ["ADMIN-PORTAL", "CRM-APP"], role="상담"),
    "cs03": _account(["PC-CS-03"], ["ADMIN-PORTAL", "CRM-APP"], role="상담"),
    "vip01": _account(["PC-VIP-01"], ["ADMIN-PORTAL", "CRM-APP"], role="VIP 상담",
                      grades=["VIP"]),
    "teller01": _account(["PC-TEL-01"], ["ADMIN-PORTAL", "CORE-BANK"], role="창구"),
    "teller02": _account(["PC-TEL-02"], ["ADMIN-PORTAL", "CORE-BANK"], role="창구 책임자"),
    "leave01": _account(["PC-LV-01"], ["ADMIN-PORTAL", "CRM-APP"], role="상담",
                        resign_notice="2026-12-10"),
    "new01": _account(["PC-NEW-01"], ["ADMIN-PORTAL"], role="신입", hired="2026-12-21"),
    "left01": _account(["PC-LEFT-01"], ["ADMIN-PORTAL", "CRM-APP"], role="상담",
                       status="left", left_on="2026-10-31"),
    "dormant01": _account(["PC-DOR-01"], ["ADMIN-PORTAL", "CRM-APP"], role="상담",
                          status="dormant", last_login="2026-05-02"),
    "back01": _account(["PC-BACK-01"], ["ADMIN-PORTAL", "CRM-APP"], role="상담",
                       last_login="2026-05-02", reinstated="2026-12-21"),
    "vendor01": _account(["PC-VEN-01"], ["ADMIN-PORTAL", "WAS-01"], type="vendor",
                         contract_servers=["WAS-01"]),
    # 서비스 계정: 사람이 직접 로그인하지 않는다.
    "svc_batch": _account(["BATCH-01"], ["ADMIN-PORTAL", "CUSTOMER-DB"], hours=(1, 4),
                          type="service", interactive=False, tables=["daily_settle"]),
    "svc_monitor": _account(["MON-01"], [f"WAS-{i:02d}" for i in range(1, 21)],
                            hours=(0, 24), type="service", interactive=False),
    "svc_backup": _account(["BATCH-02"], ["CUSTOMER-DB", "BACKUP-DB"], hours=(0, 5),
                           type="service", interactive=False),
    "svc_was": _account(["WAS-01"], ["WAS-01"], hours=(0, 24), type="service",
                        interactive=False),
    # 고객: 금액 단위는 원
    "cust1001": _account(["MOBILE-1001"], ["CORE-BANK"], hours=(0, 24), type="customer",
                         usual_amount=200_000, daily_limit=10_000_000,
                         payees={"110-222": "2026-03-01"}),
}

ASSETS = {
    "CUSTOMER-DB": {"level": "critical"},
    "BACKUP-DB": {"level": "critical", "copy_of": "CUSTOMER-DB"},
    "DEV-DB": {"level": "critical", "copy_of": "CUSTOMER-DB"},
    "HR-DB": {"level": "critical"},
    **{name: {"level": "normal"} for name in (
        "ADMIN-PORTAL", "JUMP-01", "PRJ-01", "CRM-APP", "CORE-BANK", "DEPLOY-SVR",
        "FDS-CONSOLE", "LOG-SVR", "FILE-SVR", "NETLINK-GW", "MAIL-GW", "MODEL-SVR")},
    **{f"WAS-{i:02d}": {"level": "normal"} for i in range(1, 21)},
}

HOLIDAYS = {"2026-12-25"}
ISSUED_TOKENS = {"T-4410": "cs01"}        # 인증 서버가 실제로 발급한 토큰
CANARY_RECORDS = {"R-90417"}              # 실제 고객이 아닌 미끼 레코드
APPROVED_HASHES = {"sha256:3f9a"}         # 배포가 승인된 파일
NOTICES = [{"type": "maintenance", "day": "2026-12-19", "note": "정기 점검"},
           {"type": "year_end", "start": "2026-12-20", "end": "2027-01-20", "note": "연말정산"}]
