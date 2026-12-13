"""Run separately. Modify only an isolated copy and verify the exact failure set."""
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from xml.etree import ElementTree

root = Path(__file__).resolve().parent
with tempfile.TemporaryDirectory(dir=root) as directory:
    work = Path(directory)
    for name in ("conftest.py", "test_role_sys_admin.py", "role_matrix.yml"):
        shutil.copy(root / name, work)
    src = (root / "reference.py").read_text("utf8")
    condition = 'if code in grant["permissions"]:'
    assert src.count(condition) == 1
    (work / "reference.py").write_text(src.replace(condition, "if True:"), "utf8")
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "--junitxml=mutation.xml"],
        cwd=work, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    if result.returncode != 1:
        raise RuntimeError(result.stdout)
    cases = ElementTree.parse(work / "mutation.xml").findall(".//testcase")
    assert len(cases) == 63
    for prefix, count in [("test_deny", 31), ("test_business", 14),
                          ("test_staff_denied", 3)]:
        group = [case for case in cases if case.get("name").startswith(prefix)]
        assert len(group) == count
        for case in group:
            message = case.find("failure").get("message")
            assert "expected=403 actual=20" in message, message
        print(prefix, count, "expected failures")
    assert sum(case.find("failure") is not None for case in cases) == 48
    assert not any(case.find("error") is not None for case in cases)
    print("Mutation detected")
