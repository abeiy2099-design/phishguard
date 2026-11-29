from app.analysis.parse import looks_like_email, parse_message
from tests.helpers import fixture, mk


def test_headers_bodies_and_links_from_multipart():
    p = parse_message(fixture("clean_newsletter.eml"))
    assert p.subject == "This week: five reads on winter vegetables"
    assert p.from_addr == "newsletter@gardenweekly.example" and p.from_name == "Garden Weekly"
    assert p.from_domain == "gardenweekly.example"
    assert "dmarc=pass" in p.auth_results
    assert len(p.received) == 1
    assert "cover crops" in p.text and "cover crops" in p.html_text
    hrefs = {link.href for link in p.links}
    assert "https://www.gardenweekly.example/issues/482" in hrefs
    assert any(link.text == "Read this issue online" for link in p.links)


def test_attachment_metadata_only():
    p = parse_message(fixture("phish_invoice_attachment.eml"))
    names = [a.filename for a in p.attachments]
    assert names == ["Invoice_INV-20931.pdf.html", "Remittance.zip"]
    assert all(len(a.sha256) == 64 and a.size > 0 for a in p.attachments)
    assert "Placeholder fixture" not in p.text  # attachment contents never end up in the body text


def test_script_and_style_text_is_ignored():
    p = mk(body="<style>.x{color:red}</style><script>var a='https://evil.example'</script><p>Visible</p>", html=True)
    assert p.html_text == "Visible"
    assert not p.links


def test_only_http_links_are_collected():
    p = mk(body='<a href="mailto:a@b.example">mail</a><a href="javascript:alert(1)">js</a><a href="https://ok.example/x">ok</a>', html=True)
    assert [link.href for link in p.links] == ["https://ok.example/x"]


def test_plain_text_urls_trim_trailing_punctuation():
    p = mk(body="See https://site.example/page. Thanks")
    assert p.links[0].href == "https://site.example/page"


def test_garbage_input_does_not_crash():
    for raw in (b"", b"\x00\xff\xfe" * 100, b"not an email at all", b"From: \n\n" + b"A" * 10_000, b"Content-Type: multipart/mixed; boundary=\n\n--"):
        p = parse_message(raw)
        assert isinstance(p.links, list)


def test_looks_like_email():
    assert looks_like_email(parse_message(fixture("clean_colleague.eml")))
    assert not looks_like_email(parse_message(b"just some words\nand more words"))


def test_malformed_from_header():
    p = mk({"From": "<<<not valid"})
    assert p.from_domain == "" or "@" not in p.from_domain
