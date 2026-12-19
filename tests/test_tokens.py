import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from auth import AuthSettings, extract_roles

from conftest import SETTINGS, bearer


def test_valid_token_returns_user(client, make_token):
    resp = client.get("/me", headers=bearer(make_token()))
    assert resp.status_code == 200
    assert resp.json() == {
        "sub": "user-1",
        "preferred_username": "jdoe",
        "email": "jdoe@example.test",
        "name": "J Doe",
        "roles": ["admin"],
    }


def test_matching_role_allowed(client, make_token):
    assert client.get("/admin", headers=bearer(make_token())).status_code == 200


def test_missing_role_forbidden(client, make_token):
    resp = client.get("/reception", headers=bearer(make_token()))
    assert resp.status_code == 403
    assert resp.json() == {"detail": "Authorization failed"}


# A realm user with none of this app's roles (e.g. only another app's): a valid token for this app, no access.
NO_APP_ROLE = {"resource_access": {"other-app": {"roles": ["reception"]}}}


@pytest.mark.parametrize("path", ["/me", "/any-role", "/admin"])
def test_valid_token_without_app_role_forbidden(client, make_token, path):
    resp = client.get(path, headers=bearer(make_token(**NO_APP_ROLE)))
    assert resp.status_code == 403
    assert resp.json() == {"detail": "Authorization failed"}


def test_token_claims_needs_no_role(client, make_token):
    # For routes like /api/auth/me: the UI learns the user has no roles and can say so.
    resp = client.get("/token", headers=bearer(make_token(**NO_APP_ROLE)))
    assert resp.status_code == 200
    assert resp.json()["preferred_username"] == "jdoe"
    assert resp.json()["roles"] == []


def test_token_claims_still_checks_the_token(client, make_token):
    assert client.get("/token").status_code == 401
    assert client.get("/token", headers=bearer(make_token(azp="some-other-app"))).status_code == 401


def test_any_role_allowed(client, make_token):
    assert client.get("/any-role", headers=bearer(make_token())).status_code == 200


def test_no_header(client):
    resp = client.get("/me")
    assert resp.status_code == 401
    assert resp.headers["www-authenticate"] == "Bearer"


def test_not_bearer_scheme(client, make_token):
    assert client.get("/me", headers={"Authorization": f"Basic {make_token()}"}).status_code == 401


def test_garbage_token(client):
    resp = client.get("/me", headers=bearer("not-a-jwt"))
    assert resp.status_code == 401
    assert resp.headers["www-authenticate"] == 'Bearer error="invalid_token"'


@pytest.mark.parametrize(
    ("overrides", "detail"),
    [
        ({"exp": int(time.time()) - 120}, "Token has expired"),
        ({"iss": "https://kc.test/realms/other"}, "Invalid token"),
        ({"aud": "account"}, "Invalid token"),
        ({"azp": "some-other-app"}, "Token was issued to another client"),
        ({"typ": "ID"}, "Not an access token"),
        ({"typ": "Refresh"}, "Not an access token"),
    ],
)
def test_rejected_claims(client, make_token, overrides, detail):
    resp = client.get("/me", headers=bearer(make_token(**overrides)))
    assert resp.status_code == 401
    assert resp.json() == {"detail": detail}


@pytest.mark.parametrize("claim", ["exp", "iat", "sub", "azp", "aud", "iss"])
def test_missing_required_claim(client, make_token, claim):
    assert client.get("/me", headers=bearer(make_token(drop=[claim]))).status_code == 401


def test_expired_within_leeway_accepted(client, make_token):
    token = make_token(exp=int(time.time()) - 10)
    assert client.get("/me", headers=bearer(token)).status_code == 200


def test_signed_with_another_key(client, make_token):
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert client.get("/me", headers=bearer(make_token(key=other))).status_code == 401


def test_hmac_with_public_key_refused(client, make_token):
    # Only RS256 is accepted, whatever key an HMAC token was signed with.
    token = make_token(key="secret-key-at-least-32-bytes-long!!", algorithm="HS256")
    assert client.get("/me", headers=bearer(token)).status_code == 401


def test_alg_none_refused(client):
    unsigned = jwt.encode({"sub": "x"}, None, algorithm="none", headers={"kid": "test-key"})
    assert client.get("/me", headers=bearer(unsigned)).status_code == 401


def test_unknown_key_id_refused(client, make_token):
    assert client.get("/me", headers=bearer(make_token(headers={"kid": "unknown"}))).status_code == 401


def test_unknown_key_ids_dont_flood_keycloak(client, make_token, jwks):
    # Tokens with made-up key ids, no login needed: only the first one may refetch the keys (PyJWT 2.14+ cooldown).
    for i in range(5):
        assert client.get("/me", headers=bearer(make_token(headers={"kid": f"made-up-{i}"}))).status_code == 401
    assert jwks["calls"] == 2  # first load + one refetch


def test_keys_unavailable_is_503(client, make_token, jwks):
    jwks["down"] = True
    resp = client.get("/me", headers=bearer(make_token()))
    assert resp.status_code == 503
    assert resp.json() == {"detail": "Authentication service unavailable"}


def test_keys_are_cached(client, make_token, jwks):
    for _ in range(3):
        assert client.get("/me", headers=bearer(make_token())).status_code == 200
    assert jwks["calls"] == 1


def test_other_apps_roles_ignored(client, make_token):
    # The token carries `reception` for another app's client only: not a methub role.
    assert client.get("/reception", headers=bearer(make_token())).status_code == 403


def test_roles_sources():
    claims = {
        "realm_access": {"roles": ["realm-role", "uma_authorization", "default-roles-iassis"]},
        "resource_access": {"methub": {"roles": ["admin"]}, "other": {"roles": ["x"]}},
    }
    assert extract_roles(SETTINGS, claims) == ["admin"]  # default: this app's client roles
    realm = SETTINGS.model_copy(update={"roles_source": "realm"})
    assert extract_roles(realm, claims) == ["realm-role"]
    both = SETTINGS.model_copy(update={"roles_source": "both"})
    assert extract_roles(both, claims) == ["admin", "realm-role"]
    keep_all = realm.model_copy(update={"roles_exclude": ""})
    # default-roles-<realm> is always dropped, even with an empty exclude list
    assert extract_roles(keep_all, claims) == ["realm-role", "uma_authorization"]


def test_settings_from_env(monkeypatch):
    monkeypatch.setenv("AUTH_KEYCLOAK_URL", "https://kc.test/")
    monkeypatch.setenv("AUTH_KEYCLOAK_REALM", "iassis")
    monkeypatch.setenv("AUTH_AUDIENCE", "methub")
    monkeypatch.setenv("AUTH_ALLOWED_AZP", "methub-web, other-web")
    settings = AuthSettings(_env_file=None)
    assert settings.issuer == "https://kc.test/realms/iassis"
    assert settings.allowed_azp_set == {"methub-web", "other-web"}
