import netaudit_exposure as ex


def test_web_config_leading_comments():
    validate = next(rx for paths, rx, *_ in ex.CONFIG_FILES if "/web.config" in paths)
    prefix = "<?xml version='1.0'?>\n" + "<!-- example -->\n" * 20
    assert validate(prefix + "<configuration>")
    assert not validate(prefix + "<other>")
    assert not validate("<!--<configuration>")
    assert not validate("<!--<configuration>-->")
