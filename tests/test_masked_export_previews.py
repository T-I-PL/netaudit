import pytest

import netaudit_exposure as exposure


@pytest.mark.parametrize("filename,ctype", [
    ("records.csv", "application/octet-stream"),
    ("export", "text/csv; charset=utf-8"),
    ("records%2etsv", "text/plain"),
    ("export", "text/tab-separated-values"),
    ("records.SQL", "text/plain"),
    ("export", "application/sql"),
    ("key.gpg", "application/octet-stream"),
    ("export", "application/pgp-keys"),
    ("key.pgp", "application/octet-stream"),
])
def test_export_evidence_keeps_metadata_without_copying_rows(filename, ctype):
    body = "demo,example-value"
    url = f"https://example.com/{filename}?key=example-value"
    response = dict(status=200, ctype=ctype, body=body, data=body.encode())
    ev = exposure.evidence(url, response)
    assert "example-value" not in str(ev)
    assert ev["size"] == len(body) and ev["status"] == 200
    assert ev["url"] == url.split("?")[0]
    assert exposure.evidence(url, response, mask=False)["snippet"] == body
