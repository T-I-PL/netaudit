import pytest

import netaudit_exposure as exposure


@pytest.mark.parametrize("body", [
    "SetEnv DB_PASSWORD example-hidden",
    '\ufeff  sEtEnV  "DB_PASSWORD"  "example-hidden"',
    "php_value mysql.default_password example-hidden",
    "  PHP_ADMIN_VALUE\tpdo.dsn.app\texample-hidden",
    "SetEnv DB_PASSWORD first\\\n  example-hidden",
    "<?php mysqli_connect('db', 'user', 'example-hidden');",
    "<?php $db = new \\PDO(\n  'driver', 'user',\n  'example-hidden');",
    "<?php $db = new mysqli('db', 'user', 'example-hidden');",
    "<?php $db->real_connect('db', 'user', 'example-hidden');",
    "<?php mysql_pconnect('db', 'user', 'example-hidden",
    "database:\n  password: |\n    example-hidden\n    second-line",
    "database:\r\n  'password': >- # folded\r\n    example-hidden",
    '  "password": |2-\n    example-hidden',
    "password: &setting !!str >+\n  example-hidden",
    "password:\n  - |\n    example-hidden",
])
def test_config_snippets_are_masked_before_truncation(body):
    response = dict(status=200, ctype="text/plain", body=body, data=body.encode())
    url = "https://example.com/settings"
    safe = exposure.evidence(url, response)
    assert safe["snippet"] == exposure.MASK
    assert safe["size"] == len(response["data"])
    assert "example-hidden" not in exposure.redact(body)
    assert exposure.redact(body, mask=False) == body
    assert "example-hidden" in exposure.evidence(url, response, mask=False)["snippet"]


def test_plain_configuration_is_still_readable():
    text = "DB_HOST: db.example.com\nAPP_DEBUG: false\n# route -> local"
    assert exposure.redact(text) == text
