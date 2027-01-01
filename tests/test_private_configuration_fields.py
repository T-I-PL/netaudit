import pytest

import netaudit_exposure as exq

MASK = "••••••"


@pytest.mark.parametrize("name", ["APP_KEY", "JWT_KEY", "ENCRYPTION_KEY", "DATABASE_URL", "REDIS_URL",
                                  "MONGO_URI", "SENTRY_DSN", "SOMETHING_CUSTOM"])
def test_other_settings_are_private(name):
    assert "private-value" not in exq.redact(name + "=private-value")


def test_git_remote_userinfo_is_redacted():
    text = '[remote "origin"]\nurl = https://example:private-value@example.com/project'
    assert "private-value" not in exq.redact(text)
    assert "private-value" in exq.redact(text, False)


@pytest.mark.parametrize("text", [
    "custom_setting=example-value", 'customSetting: "example-value"',
    '{"customSetting":"example-value","user":"app"}',
    '<add key="CompanySetting" value="example-value" />',
    "https://user:pass@example-value@example.com/project",
])
def test_unknown_configuration_values_and_url_userinfo(text):
    assert "example-value" not in exq.redact(text)
    assert exq.redact(text, False) == text


@pytest.mark.parametrize("text", [
    "<password><![CDATA[private-value]]></password>",
    "<password><![CDATA[private-value",
    "<setting><value>private-value</value></setting>",
    'CUSTOM="first"private-value\nDB_USER=app',
    "CUSTOM=''private-value\nDB_USER=app",
    '{"tokens":["private-value","other"],"user":"app"}',
    '{"tokens":[\n"private-value"',
])
def test_multiline_and_adjacent_values(text):
    out = exq.redact(text)
    assert "private-value" not in out
    assert MASK in out
    if "app" in text:
        assert "app" in out


def test_nested_json_and_public_url_stay_readable():
    text = '{"database":{"password":"secret","user":"app"},"token":"other"}'
    assert exq.redact(text) == text.replace("secret", MASK).replace("other", MASK)
    assert exq.redact("https://x:pass@example.com:8443/path") == f"https://{MASK}@example.com:8443/path"
