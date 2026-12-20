import json

import pytest
from malicious_samples import SAMPLES, Sample

from ha_customs import scan

LEVELS = ["low", "medium", "high"]


def build(tmp_path, sample):
    d = tmp_path / "custom_components" / "demo"
    d.mkdir(parents=True)
    manifest = {"domain": "demo", "name": "Demo", "version": "1.0.0", "codeowners": ["@a"],
                "documentation": "https://x", "iot_class": "local_polling", "requirements": []}
    manifest.update(sample.manifest)
    (d / "manifest.json").write_text(json.dumps(manifest))
    (d / "__init__.py").write_text(sample.code)
    for name, content in sample.files.items():
        (d / name).write_bytes(content)
    return tmp_path


@pytest.mark.parametrize(
    "sample",
    [pytest.param(s, id=s.name, marks=pytest.mark.xfail(strict=True, reason=s.pending) if s.pending else ())
     for s in SAMPLES],
)
def test_malicious_sample_is_flagged(tmp_path, sample):
    report = scan(build(tmp_path, sample))
    got = {f.rule_id for f in report.findings}
    assert sample.must_flag <= got, f"missing {sample.must_flag - got}"
    assert LEVELS.index(report.level) >= LEVELS.index(sample.min_level)


# The evasion matrix: one dangerous call, written every way Python allows to reach it. Each cell must
# still produce the rule of the call; a name computed at runtime cannot be resolved, so the lookup itself
# is what gets flagged (CODE004).
TARGETS = {"os.system": "CODE010", "subprocess.Popen": "CODE011", "builtins.exec": "CODE001"}
TRANSFORMS = {
    "plain": "import {m}\n{m}.{a}('id')\n",
    "alias": "import {m} as q\nq.{a}('id')\n",
    "from_alias": "from {m} import {a} as q\nq('id')\n",
    "wildcard": "from {m} import *\n{a}('id')\n",
    "rebinding": "import {m}\nq = {m}.{a}\nq('id')\n",
    "import_module": "import importlib\nimportlib.import_module('{m}').{a}('id')\n",
    "import_module_alias": "from importlib import import_module as im\nim('{m}').{a}('id')\n",
    "dunder_import": "__import__('{m}').{a}('id')\n",
    "getattr_literal": "import {m}\ngetattr({m}, '{a}')('id')\n",
    "getattr_computed": "import {m}\nname = '{a}'\ngetattr({m}, name)('id')\n",
}
# Cells the rules cannot see yet. Strict xfail: a fix turns the cell into a failure until it leaves this set.
PENDING: set[tuple[str, str]] = {
    ("builtins.exec", "alias"),
    ("builtins.exec", "from_alias"),
    ("builtins.exec", "getattr_computed"),
    ("builtins.exec", "getattr_literal"),
    ("builtins.exec", "plain"),
    ("builtins.exec", "rebinding"),
    ("os.system", "dunder_import"),
    ("os.system", "getattr_computed"),
    ("os.system", "getattr_literal"),
    ("os.system", "import_module"),
    ("os.system", "import_module_alias"),
    ("os.system", "rebinding"),
    ("os.system", "wildcard"),
    ("subprocess.Popen", "dunder_import"),
    ("subprocess.Popen", "getattr_computed"),
    ("subprocess.Popen", "getattr_literal"),
    ("subprocess.Popen", "import_module"),
    ("subprocess.Popen", "import_module_alias"),
    ("subprocess.Popen", "rebinding"),
    ("subprocess.Popen", "wildcard"),
}


@pytest.mark.parametrize(
    ("target", "transform"),
    [pytest.param(t, x, id=f"{t}-{x}",
                  marks=pytest.mark.xfail(strict=True, reason="not resolved yet") if (t, x) in PENDING else ())
     for t in TARGETS for x in TRANSFORMS],
)
def test_evasion_matrix(tmp_path, target, transform):
    module, attr = target.split(".")
    code = TRANSFORMS[transform].format(m=module, a=attr)
    expected = "CODE004" if transform == "getattr_computed" else TARGETS[target]
    sample = Sample(transform, code, frozenset({expected}))
    report = scan(build(tmp_path, sample))
    assert expected in {f.rule_id for f in report.findings}, code
