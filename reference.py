"""In-process IAM reference for synthetic fixtures only."""
from uuid import uuid4

from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel

REGISTRY = """
iam.user.read
iam.user.manage
iam.role.assign
sys.config.manage
audit.log.read
crm.member.read
crm.member.manage
crm.contact.read
crm.contact.manage
crm.member.export
crm.followup.write
opp.deal.read
opp.deal.manage
opp.deal.assign
opp.deal.export
lead.pool.read
lead.pool.manage
lead.pool.assign
lead.pool.export
iam.role.manage
iam.permission.manage
sys.site.manage
sys.org.manage
audit.log.export
kb.article.read
kb.article.manage
sop.flow.read
sop.flow.manage
match.resource.read
match.resource.manage
portal.page.manage
dashboard.metric.read
dashboard.metric.export
ai.tool.use
ai.tool.manage
mini.content.manage
""".split()


class Invite(BaseModel):
    name: str
    site: str


def principal(request: Request):
    state = request.app.state
    token = request.headers.get("Authorization", "")
    claims = state.tokens.get(token)
    if not claims or not state.users[claims["sub"]]["active"]:
        raise HTTPException(401, "invalid_session")
    return claims


def require_permission(fixed=None):
    def check(request: Request, claims=Depends(principal)):
        code = fixed or request.path_params["code"]
        state = request.app.state
        actor = state.users[claims["sub"]]
        if code not in REGISTRY:
            raise HTTPException(404, "unknown_permission")
        for role in actor["roles"]:
            grant = state.matrix[role]
            if code in grant["permissions"]:
                return actor, grant["scope"], claims
        raise HTTPException(403, "permission_denied")
    return check


def visible(actor, scope, row):
    return actor["org"] == row["org"] and (
        scope == "org" or actor["site"] == row["site"]
    )


def create_app(matrix, users, tokens, sites, clock):
    app = FastAPI(debug=False)
    state = app.state
    state.users, state.tokens, state.matrix = users, tokens, matrix
    state.auth_events = []

    @app.middleware("http")
    async def audit(request, call_next):
        response = await call_next(request)
        actor = tokens.get(request.headers.get("Authorization"), {}).get("sub")
        state.auth_events.append(dict(actor=actor, path=request.url.path,
                                      method=request.method, status=response.status_code))
        return response

    @app.get("/__probe__/{code}")
    def probe(code: str, ctx=Depends(require_permission())):
        return {"code": code, "scope": ctx[1]}

    @app.get("/__probe__/{code}/records")
    def records(code: str, ctx=Depends(require_permission())):
        actor, scope, _ = ctx
        return [site for site, org in sites.items()
                if visible(actor, scope, dict(org=org, site=site))]

    @app.get("/api/iam/users")
    def listing(ctx=Depends(require_permission("iam.user.read"))):
        return [u for u in users.values() if visible(*ctx[:2], u)]

    @app.post("/api/iam/users", status_code=201)
    def invite(body: Invite, ctx=Depends(require_permission("iam.user.manage"))):
        actor, scope, _ = ctx
        if not visible(actor, scope, dict(org=sites.get(body.site), site=body.site)):
            raise HTTPException(403, "outside_scope")
        uid = str(uuid4())
        users[uid] = dict(id=uid, name=body.name, site=body.site, org=actor["org"],
                          active=False, roles=["staff"], totp=False, status="invited")
        return users[uid]

    def target(uid, ctx):
        if uid not in users or not visible(*ctx[:2], users[uid]):
            raise HTTPException(404, "unknown_user")
        return users[uid]

    @app.post("/api/iam/users/{uid}/disable")
    def disable(uid: str, ctx=Depends(require_permission("iam.user.manage"))):
        if uid == ctx[0]["id"]:
            raise HTTPException(403, "self_disable_forbidden")
        user = target(uid, ctx)
        user["active"] = False
        return user

    @app.post("/api/iam/users/{uid}/roles/{role}")
    def assign(uid: str, role: str, ctx=Depends(require_permission("iam.role.assign"))):
        actor, _, claims = ctx
        if uid == actor["id"]:
            raise HTTPException(403, "self_assignment_forbidden")
        user = target(uid, ctx)
        if role not in matrix:
            raise HTTPException(404, "unknown_role")
        if role == "sys_admin":
            otp_at = claims.get("otp_at")
            if ("otp" not in claims["amr"] or otp_at is None
                    or not 0 <= clock() - otp_at <= 300):
                raise HTTPException(401, "step_up_required")
        if role not in user["roles"]:
            user["roles"].append(role)
        return user

    @app.delete("/api/iam/users/{uid}/roles/{role}")
    def revoke(uid: str, role: str, ctx=Depends(require_permission("iam.role.assign"))):
        user = target(uid, ctx)
        if role not in user["roles"]:
            raise HTTPException(404, "not_assigned")
        if role == "sys_admin" and user["active"] and not any(
            u["org"] == user["org"] and u["active"] and u["id"] != uid
            and role in u["roles"] for u in users.values()
        ):
            raise HTTPException(409, "last_admin")
        user["roles"].remove(role)
        return user

    return app
