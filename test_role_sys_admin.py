import pytest

from reference import REGISTRY

ALLOW = ("iam.user.read", "iam.user.manage", "iam.role.assign",
         "sys.config.manage", "audit.log.read")
DENY = sorted(set(REGISTRY).difference(ALLOW))
BUSINESS = [p for p in DENY if p.startswith(("crm.", "opp.", "lead."))]
USERS = "/api/iam/users"
ASSIGN = "iam.role.assign"
MANAGE = "iam.user.manage"


def check(client, method, path, code, expected, error=None, token="fresh", **kwargs):
    role = "staff" if token == "staff" else "sys_admin"
    response = client.request(method, path, headers={"Authorization": "Bearer " + token},
                              **kwargs)
    info = f"role={role} permission={code} expected={expected} actual={response.status_code}"
    assert response.status_code == expected, f"{info} {response.text}"
    event = client.app.state.auth_events[-1]
    assert event == dict(actor="c" if token == "staff" else "a", method=method,
                         path=path, status=expected), info
    data = response.json()
    if error:
        assert data.get("detail") == error, f"{info} {data}"
    return data, info


@pytest.mark.parametrize("code", ALLOW)
def test_allow(client, code):
    data, info = check(client, "GET", f"/__probe__/{code}", code, 200)
    assert data == {"code": code, "scope": "org"}, info
    assert len(REGISTRY) == len(set(REGISTRY)) == 36 and len(DENY) == 31, info
    assert len(BUSINESS) == 14, info
    rows, info = check(client, "GET", f"/__probe__/{code}/records", code, 200)
    assert sorted(rows) == ["A", "B"], info


@pytest.mark.parametrize("code", DENY)
def test_deny(client, code):
    check(client, "GET", f"/__probe__/{code}", code, 403)


@pytest.mark.parametrize("code", BUSINESS)
def test_business(client, code):
    check(client, "GET", f"/__probe__/{code}/records", code, 403, "permission_denied")


def test_list(client):
    rows, info = check(client, "GET", USERS, "iam.user.read", 200)
    assert sorted((u["id"], u["site"]) for u in rows) == [
        ("a", "A"), ("b", "B"), ("c", "A"), ("d", "B")], info


def test_invite(client):
    body = dict(name="受邀员工戊（虚构）", site="B")
    row, info = check(client, "POST", USERS, MANAGE, 201, json=body)
    assert row["status"] == "invited" and body.items() <= row.items(), info
    rows, info = check(client, "GET", USERS, "iam.user.read", 200)
    assert row in rows and len(rows) == 5, info


def test_self_assignment(client, self_role):
    _, info = check(client, "POST", f"{USERS}/a/roles/{self_role}", ASSIGN,
                    403, "self_assignment_forbidden")
    assert client.app.state.users["a"]["roles"] == ["sys_admin"], info


def test_self_disable(client):
    _, info = check(client, "POST", USERS + "/a/disable", MANAGE, 403)
    assert client.app.state.users["a"]["active"], info


@pytest.mark.parametrize("token,status", [("password", 401), ("expired", 401),
                                         ("boundary", 200)])
def test_step_up(client, token, status):
    _, info = check(client, "POST", USERS + "/c/roles/sys_admin", ASSIGN, status,
                    "step_up_required" if status == 401 else None, token)
    assert ("sys_admin" in client.app.state.users["c"]["roles"]) == (status == 200), info


@pytest.mark.parametrize("disable,status", [(True, 409), (False, 200)])
def test_last_admin(client, disable, status):
    if disable:
        _, info = check(client, "POST", USERS + "/b/disable", MANAGE, 200)
        assert not client.app.state.users["b"]["active"], info
    _, info = check(client, "DELETE", USERS + "/a/roles/sys_admin", ASSIGN, status)
    assert ("sys_admin" in client.app.state.users["a"]["roles"]) == disable, info


@pytest.mark.parametrize("method,path,code,body", [
    ("GET", USERS, "iam.user.read", None),
    ("POST", USERS, MANAGE, {"site": "A", "name": "虚构员工"}),
    ("POST", USERS + "/a/roles/staff", ASSIGN, None),
])
def test_staff_denied(client, method, path, code, body):
    check(client, method, path, code, 403, "permission_denied", token="staff", json=body)
