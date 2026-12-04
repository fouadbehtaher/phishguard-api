import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lambda"))
import phishguard as pg

def test_known_good_is_low():
    for u in ("https://www.google.com/search?q=cats", "https://github.com/fouadbehtaher", "https://aou.edu.eg"):
        assert pg.analyze(u)["label"] == "low_risk", u

def test_ip_host_and_http():
    r = pg.analyze("http://192.168.1.5/login")
    assert r["score"] >= 40 and any("IP" in x for x in r["reasons"])

def test_brand_impersonation():
    r = pg.analyze("https://paypal.account-verify.top/signin")
    assert r["label"] == "phishing_likely"

def test_at_sign_trick():
    assert any("'@'" in x for x in pg.analyze("https://google.com@evil.example/login")["reasons"])

def test_own_brand_domain_not_flagged_as_impersonation():
    assert not any("brand" in x for x in pg.analyze("https://www.paypal.com/signin")["reasons"])

def test_invalid():
    assert pg.analyze("")["label"] == "invalid"

def test_handler_ok_and_validation():
    ev = {"body": json.dumps({"urls": ["https://example.com", "http://1.2.3.4/verify"]})}
    out = pg.handler(ev); assert out["statusCode"] == 200
    assert len(json.loads(out["body"])["results"]) == 2
    assert pg.handler({"body": "{}"})["statusCode"] == 400
    assert pg.handler({"body": "nope"})["statusCode"] == 400
    assert pg.handler({"body": json.dumps({"urls": ["x"] * 21})})["statusCode"] == 400

def test_token_enforced(monkeypatch):
    monkeypatch.setenv("API_TOKEN", "s3")
    assert pg.handler({"body": json.dumps({"url": "a.com"})})["statusCode"] == 401
    assert pg.handler({"headers": {"X-Api-Token": "s3"}, "body": json.dumps({"url": "a.com"})})["statusCode"] == 200
