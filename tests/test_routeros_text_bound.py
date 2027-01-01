import netaudit_fingerprint as fp


def test_routeros_link_span():
    rule = fp.RULES_BY_ID["mikrotik"]
    prefix = "mikrotik.com/"
    assert fp._match(rule, {"body": prefix + "software/routeros", "title": ""})
    assert fp._match(rule, {"body": prefix + "a" * 256 + "routeros", "title": ""})
    assert not fp._match(rule, {"body": prefix + "a" * 257 + "routeros", "title": ""})
    assert not fp._match(rule, {"body": prefix * 50, "title": ""})
