import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "pentest"))
from cvss import base_score, rating  # noqa: E402
from findings import FINDINGS  # noqa: E402


@pytest.mark.parametrize("vector,expected", [
    # Reference scores from the FIRST CVSS v3.1 calculator.
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
    ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", 4.3),
    ("AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7),
    ("AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 8.8),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
])
def test_base_score(vector, expected):
    assert base_score(vector) == expected


def test_rating_bands():
    assert [rating(x) for x in (0, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0)] == \
        ["none", "low", "medium", "medium", "high", "high", "critical"]


def test_every_finding_has_valid_vector_and_fields():
    for f in FINDINGS:
        assert base_score(f["vector"]) > 0
        for key in ("test", "title", "owasp", "cwe", "where", "summary", "impact", "fix", "code"):
            assert f[key], (f["test"], key)
