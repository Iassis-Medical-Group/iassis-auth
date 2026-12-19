"""Checking Keycloak access tokens with PyJWT."""
import jwt

from .config import AuthSettings

# Only Keycloak's default signing algorithm. Never `none` or an HMAC algorithm.
ALGORITHMS = ["RS256"]
REQUIRED_CLAIMS = ["exp", "iat", "iss", "aud", "sub", "azp"]

_jwks_clients: dict[str, jwt.PyJWKClient] = {}


class InvalidToken(Exception):
    """The token is missing, malformed, expired or not meant for this API (answer 401)."""


class KeysUnavailable(Exception):
    """Keycloak's public keys couldn't be fetched (answer 503)."""


def _jwks_client(settings: AuthSettings) -> jwt.PyJWKClient:
    """One key client per JWKS URL, so keys stay cached across requests.

    PyJWT caches the keys for 5 min by default, and refetches them for an unknown key id (key rotation),
    at most once every 30 s (PyJWT 2.14+), so made-up key ids can't flood Keycloak.
    """
    client = _jwks_clients.get(settings.jwks_url)
    if client is None:
        client = jwt.PyJWKClient(settings.jwks_url, timeout=10)
        _jwks_clients[settings.jwks_url] = client
    return client


def verify_access_token(settings: AuthSettings, token: str) -> dict:
    """Return the claims of a valid Keycloak access token meant for this API.

    Checks: RS256 signature against Keycloak's keys, `iss`, `aud`, `exp`, that it's
    an access token (`typ` = `Bearer`, so ID and refresh tokens are refused) and that
    `azp` is an allowed client.

    Raises:
        InvalidToken: the token fails any check.
        KeysUnavailable: Keycloak's keys couldn't be fetched.
    """
    try:
        key = _jwks_client(settings).get_signing_key_from_jwt(token)
    except jwt.PyJWKClientConnectionError as exc:
        raise KeysUnavailable("Keycloak's signing keys are unavailable") from exc
    except (jwt.PyJWKClientError, jwt.InvalidTokenError) as exc:
        raise InvalidToken("Invalid token") from exc

    try:
        claims = jwt.decode(
            token,
            key.key,
            algorithms=ALGORITHMS,
            issuer=settings.issuer,
            audience=settings.audience,
            leeway=settings.leeway_seconds,
            options={"require": REQUIRED_CLAIMS},
        )
    except jwt.ExpiredSignatureError as exc:
        raise InvalidToken("Token has expired") from exc
    except jwt.InvalidTokenError as exc:
        raise InvalidToken("Invalid token") from exc

    if claims.get("typ") != "Bearer":
        raise InvalidToken("Not an access token")
    if claims["azp"] not in settings.allowed_azp_set:
        raise InvalidToken("Token was issued to another client")
    return claims


def extract_roles(settings: AuthSettings, claims: dict) -> list[str]:
    """Role names from the token, per `settings.roles_source`, minus `settings.roles_exclude_set`."""
    roles: set[str] = set()
    if settings.roles_source in ("realm", "both"):
        roles |= set(claims.get("realm_access", {}).get("roles", []))
    if settings.roles_source in ("resource", "both"):
        roles |= set(claims.get("resource_access", {}).get(settings.audience, {}).get("roles", []))
    return sorted(roles - settings.roles_exclude_set)
