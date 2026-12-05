import pytest

from server.auth import (RESOURCE, BILLING_RESOURCE, AuthServer, OAuthError, TokenError, decode_unverified,
                         pkce_challenge)


def make():
    now = [1000]
    return AuthServer(lambda: now[0]), now


def flow(auth, scopes=("tickets:read",), resource=RESOURCE, verifier="v" * 43, consent=lambda r: r):
    code = auth.authorize("c1", set(scopes), resource, pkce_challenge(verifier), consent)
    return code, verifier


def test_authorization_code_with_pkce_issues_a_scoped_audience_bound_token():
    auth, _ = make()
    code, v = flow(auth)
    claims = auth.verify(auth.token(code, v, RESOURCE))
    assert claims["aud"] == RESOURCE and claims["scope"] == "tickets:read"


def test_wrong_pkce_verifier_is_refused():
    auth, _ = make()
    code, _ = flow(auth)
    with pytest.raises(OAuthError):
        auth.token(code, "w" * 43, RESOURCE)


def test_code_is_single_use():
    auth, _ = make()
    code, v = flow(auth)
    auth.token(code, v, RESOURCE)
    with pytest.raises(OAuthError):
        auth.token(code, v, RESOURCE)


def test_token_request_for_a_different_resource_is_refused():
    auth, _ = make()
    code, v = flow(auth)
    with pytest.raises(OAuthError):
        auth.token(code, v, BILLING_RESOURCE)


def test_user_who_approves_nothing_gets_nothing():
    auth, _ = make()
    with pytest.raises(OAuthError):
        flow(auth, consent=lambda r: set())


def test_consent_can_narrow_but_never_widen():
    auth, _ = make()
    code, v = flow(auth, scopes=("tickets:read", "email:send"), consent=lambda r: r | {"files:read"})
    claims = auth.verify(auth.token(code, v, RESOURCE))
    assert set(claims["scope"].split()) == {"tickets:read", "email:send"}


def test_tokens_are_short_lived():
    auth, now = make()
    tok = auth.mint("u", RESOURCE, {"tickets:read"})
    now[0] += 299
    auth.verify(tok)
    now[0] += 2
    with pytest.raises(TokenError, match="expired"):
        auth.verify(tok)


def test_tampered_token_fails_signature_check_but_can_still_be_read_unverified():
    auth, _ = make()
    head, body, sig = auth.mint("u", RESOURCE, {"tickets:read"}).split(".")
    other = auth.mint("u", RESOURCE, {"tickets:read", "email:send"}).split(".")[1]
    forged = f"{head}.{other}.{sig}"
    with pytest.raises(TokenError, match="signature"):
        auth.verify(forged)
    assert "email:send" in decode_unverified(forged)["scope"]
