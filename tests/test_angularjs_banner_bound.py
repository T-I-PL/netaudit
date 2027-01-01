import netaudit_exposure as ex


def test_angular_banner_length():
    normal = "angular.version = {full: '1.6.1'}"
    [lib] = ex.detect_js_libs([("/", normal)])
    assert lib["version"] == "1.6.1"
    assert not ex.detect_js_libs([("/", "angular " * 64)])
    assert not ex.detect_js_libs([("/", "angular" + " " * 257 + "full: '1.6.1'")])
