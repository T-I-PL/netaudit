"""Evidence must never become a leak itself: passwords, keys and hashes are masked (principle 6)."""
import pytest

import netaudit_exposure as exq

MASK = "••••••"


def test_masks_key_value_pairs_in_config_files():
    text = "DB_HOST=localhost\nDB_PASSWORD=Sup3rS3cret!\nAPI_KEY = abcdef123456\n"
    out = exq.redact(text)
    assert "Sup3rS3cret" not in out
    assert "abcdef123456" not in out
    assert "DB_PASSWORD=" + MASK in out
    assert "DB_HOST=localhost" in out          # non-secret lines stay readable


def test_masks_php_define_and_array_literals():
    text = "define('DB_PASSWORD', 'hunter2hunter2');\n$dbpass = 'Pass4Db!';\n'password' => 'ArrPass77',"
    out = exq.redact(text)
    for secret in ("hunter2hunter2", "Pass4Db!", "ArrPass77"):
        assert secret not in out


@pytest.mark.parametrize("text, secret", [
    ("$db['default']['password'] = 'CiPass123';", "CiPass123"),
    ('$db["default"]["password"] = "DqPass456";', "DqPass456"),
    ("$db['password']='NoSpace789';", "NoSpace789"),
    ("$config['db_pass'] => 'P@ssw0rd99';", "P@ssw0rd99"),
    ("$cfg['db']['pass'] = 'ShortKey11';", "ShortKey11"),
    ("$_ENV['DB_PASSWORD'] = 'EnvPass22';", "EnvPass22"),
    ("$settings['auth_key'] = 'AuthKey33';", "AuthKey33"),
    ("$conf[password] = 'Bare44Pass';", "Bare44Pass"),
    ('"password" => "DblArrow55",', "DblArrow55"),
    ("$db = array('hostname' => 'localhost', 'password' => 'ArrIn66',);", "ArrIn66"),
])
def test_masks_php_array_index_assignment(text, secret):
    out = exq.redact(text)
    assert secret not in out
    assert MASK in out


def test_php_array_index_keeps_non_secret_values():
    out = exq.redact("$db['default']['hostname'] = 'db.local';\n$db['default']['password'] = 'Hidden77';")
    assert "$db['default']['hostname'] = 'db.local';" in out
    assert "Hidden77" not in out


@pytest.mark.parametrize("text, expected", [
    ("$db['password'] = 'my secret pass';", "$db['password'] = '" + MASK + "';"),
    ('$db["password"] = "two words";', '$db["password"] = "' + MASK + '";'),
    ("define('DB_PASSWORD', 'correct horse battery');", "define('DB_PASSWORD', '" + MASK + "');"),
    ("'password' => 'with space',", "'password' => '" + MASK + "',"),
    ('{"password": "json with spaces"}', '{"password": "' + MASK + '"}'),
    ('DB_PASSWORD="quoted env value"', 'DB_PASSWORD="' + MASK + '"'),
])
def test_masks_whole_quoted_value_with_spaces(text, expected):
    assert exq.redact(text) == expected


def test_quoted_value_does_not_swallow_next_field():
    out = exq.redact("{\"password\": \"a b\", \"user\": \"app\"}")
    assert "a b" not in out
    assert '"user": "app"' in out


def test_empty_quoted_password_is_left_as_is():
    assert exq.redact("$db['password'] = '';") == "$db['password'] = '';"


def test_masks_json_values():
    out = exq.redact('{"user": "app", "password": "json-secret-1", "token": "tok_abcdef0123"}')
    assert "json-secret-1" not in out
    assert "tok_abcdef0123" not in out
    assert '"user": "app"' in out


def test_masks_xml_elements():
    out = exq.redact("<config><user>app</user><password>xml-secret</password><token attr='1'>t0k3n</token></config>")
    assert "xml-secret" not in out
    assert "t0k3n" not in out
    assert "<user>app</user>" in out


def test_masks_htpasswd_hashes():
    text = "admin:$apr1$Wq9r8pZb$Gk2uZ5mXbLwq1yF0Hn7aU/\nbob:$2y$10$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUV0123456789"
    out = exq.redact(text)
    assert "Gk2uZ5mXbLwq1yF0Hn7aU" not in out
    assert "abcdefghijklmnopqrstuv" not in out
    assert out.splitlines() == ["admin:" + MASK, "bob:" + MASK]


def test_masks_private_key_body():
    text = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAsecretmaterial\n-----END RSA PRIVATE KEY-----"
    out = exq.redact(text)
    assert "secretmaterial" not in out
    assert out.startswith("-----BEGIN RSA PRIVATE KEY-----")
    assert "-----END" in out
    for ending in ("\n" + text.splitlines()[-1], ""):
        body = text.splitlines()[0] + "\n" + "example-material\n" * 12 + ending
        response = dict(body=body, data=body.encode(), ctype="text/plain", status=200)
        assert "example-material" not in exq.evidence("https://example.com/a", response)["snippet"]
        assert "example-material" in exq.evidence("https://example.com/a", response, mask=False)["snippet"]


def test_masks_dotnet_connection_string_and_machinekey():
    text = ('<add name="db" connectionString="Server=sql;User Id=app;Password=ConnPass123;" />\n'
            '<machineKey validationKey="A1B2C3D4E5F60718293A4B5C" decryptionKey="FFEEDDCCBBAA99887766" />')
    out = exq.redact(text)
    assert "ConnPass123" not in out
    assert "A1B2C3D4E5F60718293A4B5C" not in out
    assert "FFEEDDCCBBAA99887766" not in out


def test_plain_text_is_unchanged():
    text = "<html><title>Welcome</title><p>Nothing sensitive here.</p></html>"
    assert exq.redact(text) == text


def test_evidence_snippet_is_redacted():
    body = "DB_USER=app\nDB_PASSWORD=leaky-value-42\n"
    r = {"status": 200, "ctype": "text/plain; charset=utf-8", "data": body.encode(), "body": body, "headers": {}}
    ev = exq.evidence("https://example.test/.env", r)
    assert ev["status"] == 200 and ev["ctype"] == "text/plain" and ev["size"] == len(body)
    assert "leaky-value-42" not in ev["snippet"]
    assert "DB_USER=app" in ev["snippet"]


def test_webconfig_rating_by_content():
    rules_only = '<configuration><system.webServer><rewrite><rules/></rewrite></system.webServer></configuration>'
    creds = '<connectionStrings><add name="x" connectionString="Server=a;Password=b1;" /></connectionStrings>'
    mkey = '<machineKey validationKey="0123456789ABCDEF0123" decryptionKey="0123456789ABCDEF" />'
    assert exq.webconfig_rating(rules_only)[0] == "NISKIE"
    assert exq.webconfig_rating(creds)[0] == "WYSOKIE"
    assert exq.webconfig_rating(mkey)[0] == "KRYTYCZNE"
