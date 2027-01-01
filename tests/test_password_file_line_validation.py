import netaudit_exposure as ex


def test_password_file_is_checked_per_line():
    validate = next(rx for paths, rx, *_ in ex.CONFIG_FILES if "/.htpasswd" in paths)
    entry = "example:ABCDEFGHIJKLM"
    assert validate(entry + "\r\n\n" + entry + "\n")
    assert not validate("\n \n\t")
    assert not validate(entry + "\nexample:")
    assert not validate(entry + entry)
