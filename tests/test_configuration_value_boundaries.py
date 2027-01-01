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
