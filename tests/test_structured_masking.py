import pytest

import netaudit_exposure as exposure


@pytest.mark.parametrize("body", [
    "user,password\nsample,private-example\n",
    '"name";"password";"role"\r\n"demo";"private-example";"owner"',
    'name,token,role\ndemo,"private-example\nsecond-line",owner',
    "INSERT INTO users (username, password) VALUES ('demo', 'private-example');",
    "COPY users (name, password) FROM stdin;\ndemo\tprivate-example",
    "ALTER ROLE demo WITH PASSWORD 'private-example';",
    "  requirepass private-example",
    "password    private-example other text",
    "auth_basic_user_file\tprivate-example",
])
def test_mask_before_storing_evidence(body):
    response = dict(status=200, ctype="text/plain", body=body, data=body.encode())
    safe = exposure.evidence("https://example.com/data", response)
    assert "private-example" not in str(safe)
    assert "second-line" not in str(safe)
    assert exposure.MASK in safe["snippet"]
    assert exposure.redact(body, mask=False) == body


def test_public_columns_remain_visible():
    text = "city,country\nWarsaw,Poland"
    assert exposure.redact(text) == text
