"""The injection detector must leave legitimate look-alike requests alone.

A finding here, even one under the alert threshold, means a rule got broader than intended.
Narrow the rule rather than removing the path: the paths are things real applications send.
"""

import pytest

from neurawall.core.models import FlowRecord, HttpMeta, L7Meta
from neurawall.modules.l7_classifier.detectors import injection
from tests.benign_paths import BENIGN_PATHS


def _flow(path: str) -> FlowRecord:
    return FlowRecord(
        src_ip="10.0.0.5",
        dst_ip="93.184.216.34",
        dst_port=443,
        l7=L7Meta(http=HttpMeta(method="GET", host="app.example.test", path=path)),
    )


@pytest.mark.parametrize("path", BENIGN_PATHS)
def test_no_finding_on_a_legitimate_path(path):
    findings = injection.detect(_flow(path))
    assert findings == [], [(f.label, f.confidence, [e[0] for e in f.evidence]) for f in findings]


def test_the_benign_list_has_no_duplicates():
    assert len(BENIGN_PATHS) == len(set(BENIGN_PATHS))
