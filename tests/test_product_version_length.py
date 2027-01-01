import netaudit_fingerprint as fp


def test_exchange_build_length():
    rule = fp.RULES_BY_ID["exchange"]
    for size, accepted in [(128, True), (129, False)]:
        version = "15.1." + "0" * (size - 6) + "1"
        response = {"headers": {"x-owa-version": version}, "body": ""}
        assert (fp._version(rule, response, "https://example.com") is not None) is accepted
        assert bool(fp._exchange_eol(version)) is accepted
    assert fp._exchange_eol(None) is None
    assert fp._exchange_eol("15.1.1234")


def test_numeric_build_transformation():
    rule = fp.RULES_BY_ID["roundcube"]
    assert fp._transform(rule, "1" * 129) is None
    assert fp._transform(rule, "10501") == "1.5.1"
