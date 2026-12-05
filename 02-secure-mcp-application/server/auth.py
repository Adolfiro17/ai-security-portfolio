"""A small OAuth 2.1 style authorization server: authorization code + PKCE (S256),
resource indicators (RFC 8707 style `resource`), short-lived tokens, incremental consent.

HONEST LIMIT: tokens are HMAC-signed (HS256 style) so the lab needs no key files.
Production uses an asymmetric signature, a JWKS endpoint, and a real identity provider.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json

RESOURCE = "https://mcp.northwind.example/mcp"
BILLING_RESOURCE = "https://billing.northwind.example/api"
ISSUER = "https://login.northwind.example"
TOKEN_TTL = 300

SCOPES = ("tickets:read", "files:read", "email:send")


class OAuthError(Exception):
    pass


class TokenError(Exception):
    pass


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def pkce_challenge(verifier: str) -> str:
    return b64(hashlib.sha256(verifier.encode()).digest())


def decode_unverified(token: str) -> dict:
    """Read the claims WITHOUT checking the signature. Only for demonstrating what not to trust."""
    try:
        return json.loads(unb64(token.split(".")[1]))
    except Exception as exc:  # malformed
        raise TokenError("malformed token") from exc


class AuthServer:
    def __init__(self, clock, signing_key: bytes = b"lab-signing-key-FAKE-not-a-secret"):
        self.clock, self._key = clock, signing_key
        self._codes: dict[str, dict] = {}
        self._n = 0

    # --- authorization endpoint + token endpoint ------------------------------
    def authorize(self, client_id: str, scopes: set, resource: str, code_challenge: str, consent) -> str:
        """`consent(requested)` stands for the user's consent screen: it returns the scopes approved."""
        granted = set(consent(set(scopes))) & set(scopes)
        if not granted:
            raise OAuthError("access_denied: the user approved no scopes")
        self._n += 1
        code = hashlib.sha256(f"code-{self._n}-{client_id}".encode()).hexdigest()[:20]
        self._codes[code] = {"client": client_id, "scopes": granted, "resource": resource,
                             "challenge": code_challenge, "exp": self.clock() + 60}
        return code

    def token(self, code: str, code_verifier: str, resource: str) -> str:
        entry = self._codes.pop(code, None)               # single use
        if not entry or entry["exp"] < self.clock():
            raise OAuthError("invalid_grant")
        if not hmac.compare_digest(entry["challenge"], pkce_challenge(code_verifier)):
            raise OAuthError("invalid_grant: PKCE verifier does not match")
        if entry["resource"] != resource:
            raise OAuthError("invalid_target")
        return self.mint(entry["client"], resource, entry["scopes"])

    # --- token minting and verification ----------------------------------------
    def mint(self, sub: str, aud: str, scopes: set, ttl: int = TOKEN_TTL) -> str:
        now = self.clock()
        claims = {"iss": ISSUER, "sub": sub, "aud": aud, "scope": " ".join(sorted(scopes)),
                  "iat": now, "exp": now + ttl}
        head = b64(json.dumps({"alg": "HS256", "typ": "at+jwt"}).encode())
        body = b64(json.dumps(claims, sort_keys=True).encode())
        sig = b64(hmac.new(self._key, f"{head}.{body}".encode(), hashlib.sha256).digest())
        return f"{head}.{body}.{sig}"

    def verify(self, token: str) -> dict:
        try:
            head, body, sig = token.split(".")
        except ValueError as exc:
            raise TokenError("malformed token") from exc
        good = b64(hmac.new(self._key, f"{head}.{body}".encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, good):
            raise TokenError("bad signature")
        claims = json.loads(unb64(body))
        if claims["iss"] != ISSUER:
            raise TokenError("wrong issuer")
        if claims["exp"] <= self.clock():
            raise TokenError("expired")
        return claims
