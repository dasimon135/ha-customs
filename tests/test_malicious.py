import json

import pytest

from ha_customs import scan
from malicious_samples import SAMPLES

LEVELS = ["low", "medium", "high"]


def build(tmp_path, sample):
    d = tmp_path / "custom_components" / "demo"
    d.mkdir(parents=True)
    manifest = {"domain": "demo", "name": "Demo", "version": "1.0.0", "codeowners": ["@a"],
                "documentation": "https://x", "iot_class": "local_polling", "requirements": []}
    manifest.update(sample.manifest)
    (d / "manifest.json").write_text(json.dumps(manifest))
    (d / "__init__.py").write_text(sample.code)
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
