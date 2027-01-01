import re

import netaudit_exposure as ex


def test_whitespace_is_local_to_a_line():
    env = next(rx for path, rx, *_ in ex.GENERIC_FILES if path == "/.env")
    for pattern in [env, ex._ENV]:
        assert re.search(pattern, "\n \tAPP_NAME = example", re.M)
        assert not re.search(pattern, "APP_NAME\n= example", re.M)
        assert not re.search(pattern, "\n" * 256, re.M)

    access = next(rx for paths, rx, *_ in ex.CONFIG_FILES if "/.htaccess" in paths)
    assert re.search(access, "\n\tRewriteEngine off", re.M).start() == 1
