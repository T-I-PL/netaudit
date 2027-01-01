import netaudit_exposure as ex


def test_partial_listing_tags_do_not_consume_the_next_link():
    body = '<a href="one.txt">one</a><a href="partial<a href="two.txt">two</a>'
    assert list(ex._listing_links(body)) == ["one.txt", "two.txt"]
    assert not list(ex._listing_links('<a href="../">up</a><a href="?order">sort</a>'))


def test_listing_attribute_bounds():
    assert not list(ex._listing_links('<a href="' + "x" * 4097 + '">text</a>'))
    assert not list(ex._listing_links('<a ' + " " * 8192 + 'href="one.txt">text</a>'))
