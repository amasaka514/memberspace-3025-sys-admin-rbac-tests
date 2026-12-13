from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from reference import create_app

MATRIX = yaml.safe_load(Path(__file__).with_name("role_matrix.yml").read_text("utf8"))


def pytest_generate_tests(metafunc):
    if "self_role" in metafunc.fixturenames:
        metafunc.parametrize("self_role", sorted(MATRIX))


@pytest.fixture
def client():
    org = "虚构集团"
    sites = {"A": org, "B": org}
    users = {}
    for uid, site, name in [
        ("a", "A", "系统管理测试员甲（虚构）"),
        ("b", "B", "系统管理测试员乙（虚构）"),
        ("c", "A", "普通员工丙（虚构）"),
        ("d", "B", "普通员工丁（虚构）"),
    ]:
        admin = uid in ("a", "b")
        users[uid] = dict(id=uid, site=site, name=name, org=org, active=True,
                          roles=["sys_admin" if admin else "staff"], totp=admin)
    now = 1800000000
    tokens = {
        "Bearer " + key: dict(sub=uid, amr=methods, otp_at=now-age)
        for key, uid, methods, age in [
            ("fresh", "a", ["pwd", "otp"], 0),
            ("boundary", "a", ["pwd", "otp"], 300),
            ("expired", "a", ["pwd", "otp"], 301),
            ("password", "a", ["pwd"], 0),
            ("staff", "c", ["pwd"], 0),
        ]
    }
    app = create_app(MATRIX, users, tokens, sites, lambda: now)
    with TestClient(app, headers={"Authorization": "Bearer fresh"},
                    raise_server_exceptions=False) as session:
        yield session
