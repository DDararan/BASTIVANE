"""BASTIVANE 시험 시나리오. 사용법은 scenarios/README.md 참고.

    from scenarios import SCENARIOS
    SCENARIOS["A-01"]["events"]     # 방어 프로그램에 넘길 이벤트 목록
"""
from . import attacks_more, attacks_spec, normals  # noqa: F401  (불러오면 등록된다)
from .common import SCENARIOS  # noqa: F401
