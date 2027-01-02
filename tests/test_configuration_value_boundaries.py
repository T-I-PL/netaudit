import pytest

import netaudit_exposure as exq

MASK = "••••••"


@pytest.mark.parametrize("cut", list(";,) }<"))
def test_punctuation_does_not_expose_a_suffix(cut):
    text = "DB_PASSWORD=first" + cut + "second\nDB_USER=app"
    assert exq.redact(text) == "DB_PASSWORD=" + MASK + "\nDB_USER=app"


def test_escaped_quotes_and_adjacent_values():
    assert exq.redact('{"password":1234,"user":"app"}') == '{"password":' + MASK + ',"user":"app"}'
    assert exq.redact(r'{"password": "begin\"end", "user": "app"}') == '{"password": "' + MASK + '", "user": "app"}'
    assert exq.redact(r"pwd='begin\'end'") == "pwd='" + MASK + "'"


@pytest.mark.parametrize("before, after", [
    ("password:\n  ", "\nuser: app"), ('"password":\n    "', '",\n"user": "app"'), ("'password' =>\r\n    '", "',\n'user' => 'app'"),
    ("define('DB_PASSWORD',\n  '", "');"), ("$password =\n  '", "';"),
])
def test_value_in_the_next_line_is_masked(before, after):
    assert exq.redact(before + "not-a-real-one" + after) == before + MASK + after


@pytest.mark.parametrize("text", ["DB_PASSWORD=\nDB_USER=app", "auth:\n  user: app\n  host: db", "'auth' => [\n  'user' => 'app'",
                                  "password:\n\nuser: app", "password:\n# a comment"])
def test_next_field_is_not_taken_for_the_value(text):
    assert exq.redact(text).endswith(text.split("\n")[-1])


@pytest.mark.parametrize("text", [
    'password: "cut off by the preview limit\ntoken: "not-a-real-one"', "password: 'open\ntoken: 'not-a-real-one'",
    'path_token: "C:\\"\ntoken: "not-a-real-one"', "'password'\n  => 'not-a-real-one',", '"password"\n: "not-a-real-one"',
    "password:\n\n  not-a-real-one", "password =\n  {noop}not-a-real-one", 'cfg[db[password]] = "not-a-real-one"',
])
def test_value_masked_before_stays_masked(text):
    assert "not-a-real-one" not in exq.redact(text)


@pytest.mark.parametrize("value", ["'Abc=not-a-real-one'", '"Abc: not-a-real-one"', "'Abc=>not-a-real-one'"])
def test_quoted_value_in_the_next_line_is_not_taken_for_a_field(value):
    q = value[0]
    assert exq.redact(f"'password' =>\n  {value},\n'user' => 'app'") == f"'password' =>\n  {q}{MASK}{q},\n'user' => 'app'"


def test_only_a_real_object_is_left_to_its_fields():
    assert "not-a-real-one" not in exq.redact('"password": {not-a-real-one}')
    assert exq.redact('"auth": { "user": "app", "password": "x" }') == '"auth": { "user": "app", "password": "' + MASK + '" }'
