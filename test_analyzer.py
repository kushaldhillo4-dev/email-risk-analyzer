from analyzer import analyze, analyze_eml


def names(result):
    return {f.message for f in result.findings}


def test_benign_email_is_low():
    r = analyze("Hi team, lunch at 1pm? Shipping update and my opinion are attached below.")
    assert r.level == "LOW"
    assert "Request for sensitive information" not in names(r)  # 'pin' must not match 'shipping'/'opinion'


def test_classic_phishing_is_high():
    text = ("URGENT: your account will be suspended. Verify your account and enter your "
            "password at http://secure-paypal-login.xyz/verify")
    r = analyze(text)
    assert r.level == "HIGH"
    assert "Possible look-alike of a known brand" in names(r)


def test_ip_link_flagged():
    assert "Link uses a raw IP address" in names(analyze("Open http://192.168.4.5/login"))


def test_real_brand_domain_not_flagged_as_lookalike():
    assert "Possible look-alike of a known brand" not in names(analyze("See https://www.paypal.com/help"))


def test_link_text_mismatch():
    html = '<a href="http://evil.top/x">https://www.paypal.com</a>'
    assert "Link text does not match its real destination" in names(analyze("", html=html))


def test_risky_attachment():
    r = analyze("see file", attachments=["invoice.exe"])
    assert "Risky attachment type" in names(r)


def test_eml_file(tmp_path):
    eml = tmp_path / "m.eml"
    eml.write_bytes(
        b"From: Bank <alerts@bank.com>\r\nReply-To: scam@evil.xyz\r\n"
        b"Subject: hi\r\nAuthentication-Results: mx; spf=fail; dkim=pass\r\n\r\n"
        b"Please send your OTP immediately.\r\n")
    r = analyze_eml(eml)
    assert "Sender authentication failed" in names(r)
    assert "Reply-To domain differs from sender domain" in names(r)


def test_google_service_domain_not_flagged():
    r = analyze("See https://notifications.googleapis.com/x and https://accounts.google.com/y")
    assert "Possible look-alike of a known brand" not in names(r)


def test_duplicate_findings_counted_once():
    r = analyze("http://paypal-fake.xyz/a http://paypal-fake.xyz/b")
    assert sum(1 for f in r.findings if f.message == "Possible look-alike of a known brand") == 1
    assert len({(f.message, f.evidence) for f in r.findings}) == len(r.findings)
