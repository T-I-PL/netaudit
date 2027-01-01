import pytest

import netaudit_cvedb as cdb
import netaudit_exposure as exposure


def test_version_limit():
    assert cdb.valid_version("1" * 128)
    assert not cdb.valid_version("1" * 129)
    assert not cdb.valid_version(None)
    assert not cdb.valid_version("")
    assert exposure.detect_js_libs([("/jquery-1.2." + "9" * 129 + ".js", "")]) == []


@pytest.mark.parametrize("a,b,result", [
    ("1.02", "1.2", 0), ("2.0", "10.0", -1), ("1.0rc1", "1.0", -1),
    ("7.4p1", "7.4", 1), ("3.0." + "1" * 5000, "3.0.1", 1),
])
def test_numeric_tokens(a, b, result):
    assert cdb.vercmp(a, b) == result
    assert cdb.vercmp(b, a) == -result
