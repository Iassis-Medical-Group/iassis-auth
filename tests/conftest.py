import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from auth import AuthSettings, make_require_roles, tokens

KID = "test-key"
SETTINGS = AuthSettings(
    keycloak_url="https://kc.test",
    keycloak_realm="iassis",
    audience="methub",
    allowed_azp="methub-web",
    _env_file=None,
)


@pytest.fixture(scope="session")
def private_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def jwks(private_key, monkeypatch):
    """Serve the test key from `PyJWKClient.fetch_data` (PyJWT's public fetch method). Returns a call log.

    Everything else (key cache, kid lookup, signature check) is PyJWT's real code.
    """
    jwk = jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
    jwk_set = {"keys": [{**jwk, "kid": KID, "alg": "RS256", "use": "sig"}]}
    state = {"calls": 0, "down": False}

    def fake_fetch_data(self):
        assert self.uri == SETTINGS.jwks_url
        state["calls"] += 1
        if state["down"]:
            raise jwt.PyJWKClientConnectionError("connection refused")
        if self.jwk_set_cache is not None:
            self.jwk_set_cache.put(jwk_set)
        return jwk_set

    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", fake_fetch_data)
    tokens._jwks_clients.clear()
    yield state
    tokens._jwks_clients.clear()


@pytest.fixture
def make_token(private_key):
    """Build a signed token that passes every check; override claims or headers per test."""

    def build(key=None, algorithm="RS256", headers=None, drop=(), **overrides):
        now = int(time.time())
        claims = {
            "iss": SETTINGS.issuer,
            "aud": ["methub", "account"],
            "azp": "methub-web",
            "typ": "Bearer",
            "sub": "user-1",
            "iat": now,
            "exp": now + 300,
            "preferred_username": "jdoe",
            "email": "jdoe@example.test",
            "name": "J Doe",
            "realm_access": {"roles": ["realm-role", "offline_access", "default-roles-iassis"]},
            "resource_access": {"methub": {"roles": ["admin"]}, "other-app": {"roles": ["reception"]}},
        }
        claims.update(overrides)
        for name in drop:
            claims.pop(name)
        return jwt.encode(claims, key or private_key, algorithm=algorithm, headers={"kid": KID, **(headers or {})})

    return build


@pytest.fixture
def client(jwks):
    require_roles = make_require_roles(SETTINGS)
    app = FastAPI()

    @app.get("/me")
    def me(user: dict = Depends(require_roles.get_current_claims)):
        return user

    @app.get("/token")
    def token(user: dict = Depends(require_roles.get_token_claims)):
        return user

    @app.get("/any-role")
    def any_role(user: dict = Depends(require_roles([]))):
        return user

    @app.get("/admin")
    def admin(user: dict = Depends(require_roles(["admin", "superadmin"]))):
        return user

    @app.get("/reception")
    def reception(user: dict = Depends(require_roles(["reception"]))):
        return user

    return TestClient(app)


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}
