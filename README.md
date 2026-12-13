# S2-IAM-030 · sys_admin 权限回归

在项目根目录用 Python 3.12 执行。Windows PowerShell 示例

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -q --junitxml=junit.xml
.\.venv\Scripts\python.exe verify_mutation.py
```

已有本地环境可直接执行最后两行。其他系统可用 python3.12 创建环境并以 .venv/bin/python 执行。预期 63 passed，独立自查输出 Mutation detected。无需启动服务器、数据库或外部账号。探针和合成令牌只用于隔离测试，禁止部署到生产。

## 数据与接口假设

conftest.py 每例重建 FastAPI 应用。虚构集团的会所 A 有系统管理测试员甲（虚构）和普通员工丙（虚构），会所 B 有系统管理测试员乙（虚构）和普通员工丁（虚构）。甲乙开启 TOTP。默认甲操作。role_matrix.yml 暂设 sys_admin 和无权限的站点角色 staff。五项允许值独立写在测试里，拒绝集取 reference.REGISTRY 的差集，检查总数、唯一性和业务项数。下表所有拒绝项名称均为暂拟。

通过 TestClient 走实际路由和 require_permission。GET /__probe__/{code} 检查授权，GET /__probe__/{code}/records 用每会所一条合成记录检查范围。每次请求核对内存 auth_events 的操作者、路径、方法和状态。状态错误示例为 role=sys_admin permission=crm.member.read expected=403 actual=200。

暂用内存字典、短 ID 和固定秒钟，Bearer 索引服务端合成声明。amr 含 otp 且 otp_at 距今 0 至 300 秒有效，密码场景保留新时间以单独验证 amr。未实现签名、动态码生成、持久化、并发锁或真实发信。邀请产生未激活记录。错误码取 JSON detail。停用、赋角、撤角路径及成功码、非末位自撤可行、仅统计同集团活跃管理员均为接口假设。只验证单集团跨会所。接入时替换 reference 的注册表、应用工厂、种子和 conftest 中的令牌、数据与时钟，按正式协议调整路径、响应解析、事件和状态读取。保持独立允许清单并重新核对数量。

## 探针用例

每个非空状态格是一条参数用例。test_allow 同时检查 scope=org 和 records 返回 A、B。test_business 另校验 permission_denied。

|权限点|test_allow 两次 GET|test_deny GET|test_business GET records|
|---|---|---|---|
|iam.user.read|200、200| | |
|iam.user.manage|200、200| | |
|iam.role.assign|200、200| | |
|sys.config.manage|200、200| | |
|audit.log.read|200、200| | |
|crm.member.read| |403|403|
|crm.member.manage| |403|403|
|crm.contact.read| |403|403|
|crm.contact.manage| |403|403|
|crm.member.export| |403|403|
|crm.followup.write| |403|403|
|opp.deal.read| |403|403|
|opp.deal.manage| |403|403|
|opp.deal.assign| |403|403|
|opp.deal.export| |403|403|
|lead.pool.read| |403|403|
|lead.pool.manage| |403|403|
|lead.pool.assign| |403|403|
|lead.pool.export| |403|403|
|iam.role.manage| |403| |
|iam.permission.manage| |403| |
|sys.site.manage| |403| |
|sys.org.manage| |403| |
|audit.log.export| |403| |
|kb.article.read| |403| |
|kb.article.manage| |403| |
|sop.flow.read| |403| |
|sop.flow.manage| |403| |
|match.resource.read| |403| |
|match.resource.manage| |403| |
|portal.page.manage| |403| |
|dashboard.metric.read| |403| |
|dashboard.metric.export| |403| |
|ai.tool.use| |403| |
|ai.tool.manage| |403| |
|mini.content.manage| |403| |

## 员工和角色用例

下表 U 代表 /api/iam/users。拒绝操作后核对角色或激活状态，成功操作检查写入。自授遍历种子中每个角色，包括重复授予。

|测试及参数|请求和断言|权限点|状态|
|---|---|---|---|
|test_list|GET U，四人及各自会所|iam.user.read|200|
|test_invite|POST U 邀请 B 员工，再 GET U 回读|iam.user.manage、iam.user.read|201、200|
|test_self_assignment[staff]|POST U/a/roles/staff，self_assignment_forbidden|iam.role.assign|403|
|test_self_assignment[sys_admin]|POST U/a/roles/sys_admin，同上|iam.role.assign|403|
|test_self_disable|POST U/a/disable|iam.user.manage|403|
|test_step_up[password-401]|POST U/c/roles/sys_admin，无 otp，step_up_required|iam.role.assign|401|
|test_step_up[expired-401]|同上，301 秒，step_up_required|iam.role.assign|401|
|test_step_up[boundary-200]|同上，300 秒可授予|iam.role.assign|200|
|test_last_admin[True-409]|POST U/b/disable，再 DELETE U/a/roles/sys_admin，保留甲|iam.user.manage、iam.role.assign|200、409|
|test_last_admin[False-200]|乙活跃，DELETE U/a/roles/sys_admin|iam.role.assign|200|
|test_staff_denied 读取|丙 GET U|iam.user.read|403|
|test_staff_denied 邀请|丙 POST U|iam.user.manage|403|
|test_staff_denied 授权|丙 POST U/a/roles/staff|iam.role.assign|403|

注册表、种子或测试规模变化后同步更新 verify_mutation.py 的预期计数。
