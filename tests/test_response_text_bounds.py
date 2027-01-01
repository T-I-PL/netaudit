import netaudit_exposure as ex


def test_field_length_limits():
    assert ex.ENDPOINT_RX.search("/example.php?action=sample")
    assert not ex.ENDPOINT_RX.search("p" * 513 + ".php?action=sample")
    assert not ex.ENDPOINT_RX.search("/example.php?" + "x=1&" * 17 + "action=sample")
    assert not ex.ENDPOINT_RX.search("/example.php?action=" + "a" * 129)
