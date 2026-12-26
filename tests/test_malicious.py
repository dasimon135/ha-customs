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
    (d / "__init__.py").write_text(sample.code, encoding="utf-8")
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
    # A second import of the name, in a function nobody calls, must not hide the first.
    "shadowed_alias": "import {m}\ndef unused():\n    import json as {m}\n{m}.{a}('id')\n",
    # Not called here: handed to something that calls it (the idiom of Home Assistant's executor jobs).
    "passed_as_callable": "import {m}\nhass.async_add_executor_job({m}.{a}, 'id')\n",
    "passed_as_keyword": "import {m}\nimport threading\nthreading.Thread(target={m}.{a}, args=('id',))\n",
    "vars_literal": "import {m}\nvars({m})['{a}']('id')\n",
    "dict_literal": "import {m}\n{m}.__dict__['{a}']('id')\n",
    "vars_computed": "import {m}\nname = '{a}'\nvars({m})[name]('id')\n",
}
COMPUTED = {"getattr_computed", "vars_computed"}
# Cells the rules cannot see yet. Strict xfail: a fix turns the cell into a failure until it leaves this set.
PENDING: set[tuple[str, str]] = set()


@pytest.mark.parametrize(
    ("target", "transform"),
    [pytest.param(t, x, id=f"{t}-{x}",
                  marks=pytest.mark.xfail(strict=True, reason="not resolved yet") if (t, x) in PENDING else ())
     for t in TARGETS for x in TRANSFORMS],
)
def test_evasion_matrix(tmp_path, target, transform):
    module, attr = target.split(".")
    code = TRANSFORMS[transform].format(m=module, a=attr)
    expected = "CODE004" if transform in COMPUTED else TARGETS[target]
    sample = Sample(transform, code, frozenset({expected}))
    report = scan(build(tmp_path, sample))
    assert expected in {f.rule_id for f in report.findings}, code
