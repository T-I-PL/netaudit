import pytest

import netaudit_exposure as exq


@pytest.mark.parametrize("text", [
    '{"password":"' + "PRIVATE_DATA" * 100 + '"}',
    '{"password":"PRIVATE_DATA',
])
def test_mask_before_truncating(text):
    r = dict(body=text, data=text.encode(), ctype="text/plain", status=200)
    assert "PRIVATE_DATA" not in exq.evidence("https://example.com/a", r)["snippet"]
    assert "PRIVATE_DATA" in exq.evidence("https://example.com/a", r, mask=False)["snippet"]
