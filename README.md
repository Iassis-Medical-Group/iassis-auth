# iassis-auth

Protect FastAPI routes with Keycloak access tokens. Shared by IASSIS Medical Group internal services.

The app's browser UI logs in to Keycloak by itself (public client, PKCE) and sends the access token on every API call
as `Authorization: Bearer <token>`. This library checks that token and its roles. That's all it does:

- no login, callback or logout routes (the UI talks to Keycloak directly)
- no session and no cookie
- no client secret
- no database

Dependencies: `fastapi`, `PyJWT[crypto]`, `pydantic`, `pydantic-settings`.

---

## What a request goes through

`require_roles([...])`, on every request:

1. Reads `Authorization: Bearer <token>`. If it's missing → **401**.
2. Checks the signature against Keycloak's public keys (JWKS). Only `RS256` is accepted. Keys are cached
   for 5 min (PyJWT's default), and a token signed with an unknown key id fetches them again, so Keycloak's
   key rotation needs no restart. That refetch happens at most once every 30 s (PyJWT 2.14+), so tokens with made-up
   key ids can't flood Keycloak.
3. Checks the claims:
   - `iss` is the realm's issuer
   - `aud` contains `AUTH_AUDIENCE`
   - `azp` is in `AUTH_ALLOWED_AZP`
   - `exp` is in the future (with `AUTH_LEEWAY_SECONDS` of clock slack)
   - `typ` is `Bearer`, so ID tokens and refresh tokens are refused

   Any check fails → **401**.
4. Reads the app's roles. None at all → **403**, even on routes that list no role: every IASSIS app shares the
   realm, so any realm user can get a token for this app. A valid token alone doesn't make them a user of it.
   None of the required ones → **403**.
5. Keycloak's keys can't be fetched → **503**. A user isn't treated as logged out just because Keycloak is down.

The dependency returns the user:

```python
{"sub": "...", "preferred_username": "jdoe", "email": "...", "name": "J Doe", "roles": ["admin"]}
```

---

## Quick start

```python
# app_auth/__init__.py  (not `auth/`: that would shadow this library's `auth` package)
from auth import AuthSettings, make_require_roles

settings = AuthSettings()                 # reads the AUTH_* env vars
require_roles = make_require_roles(settings)
```

```python
# routes/customers.py
from fastapi import APIRouter, Depends
from app_auth import require_roles

router = APIRouter()

@router.get("/customers")
def list_customers(user: dict = Depends(require_roles(["admin", "agent"]))):
    ...

@router.get("/treatments")
def list_treatments(user: dict = Depends(require_roles.get_current_claims)):  # any of this app's roles
    ...

@router.get("/api/auth/me")
def me(user: dict = Depends(require_roles.get_token_claims)):  # any valid token, even with no role
    return user
```

| Dependency | Needs |
|---|---|
| `require_roles(["a", "b"])` | a valid token with **any** of the listed roles |
| `require_roles([])` / `require_roles.get_current_claims` | a valid token with **at least one** of this app's roles |
| `require_roles.get_token_claims` | a valid token, **no role**. Only for routes that must answer users without access (e.g. `/api/auth/me`, so the UI can show "no access"). Never for app data. |

To check a token outside a route (a WebSocket, a background job), use `verify_access_token(settings, token)` and
`extract_roles(settings, claims)`. They raise `InvalidToken` or `KeysUnavailable`.

---

## Configuration

Env vars with the `AUTH_` prefix (or a `.env` file):

| Variable | Default | Notes |
|---|---|---|
| `AUTH_KEYCLOAK_URL` | **required** | Keycloak's public URL, as in the tokens' `iss` (e.g. `https://auth.example.com`). In local Docker, `http://keycloak.localhost:8080` (see keycloak-v2's README). |
| `AUTH_KEYCLOAK_REALM` | **required** | e.g. `iassis` |
| `AUTH_AUDIENCE` | **required** | The `aud` value meaning "for this API", e.g. `methub`. |
| `AUTH_ALLOWED_AZP` | **required** | Comma-separated client ids allowed to have requested the token, e.g. `methub-web`. |
| `AUTH_ROLES_SOURCE` | `resource` | `resource` = this app's client roles, `resource_access[AUTH_AUDIENCE].roles`. `realm` = `realm_access.roles` (shared by every app in the realm). `both` = union. |
| `AUTH_ROLES_EXCLUDE` | `offline_access,uma_authorization` | Roles dropped from the list. `default-roles-<realm>` is always dropped. `""` keeps all. |
| `AUTH_LEEWAY_SECONDS` | `30` | Clock slack for `exp` / `iat`. |

### Keycloak side

For each app, two clients (see keycloak-v2's realm file for `methub`):

- **`<app>-web`**: public client, standard flow, PKCE `S256`, exact redirect URIs, web origin = the app's URL, and an
  **audience mapper** that adds `<app>` to access tokens' `aud`. Its scope lists the `<app>` client roles its tokens may
  carry. → `AUTH_ALLOWED_AZP=<app>-web`
- **`<app>`**: confidential, service account only if the backend calls Keycloak's Admin API. It's the audience name and
  **holds the app's roles** as client roles, so an `admin` in one app isn't an `admin` in another. → `AUTH_AUDIENCE=<app>`

Without the audience mapper every request gets 401 (`aud` doesn't contain the app).

---

## Installation

Pin a tagged release in the consumer's `requirements.txt`:

```
iassis-auth @ git+https://github.com/Iassis-Medical-Group/iassis-auth.git@v1.0.0
```

The library's own dependencies are ranges (see `pyproject.toml`), so they fit the consumer's own pins. It needs
PyJWT 2.14 or later: older versions ask Keycloak for its keys again on every token with an unknown key id.

**Local development:** `pip install -e /path/to/iassis-auth` from the consumer's venv.

**No git in the Docker image:** build a wheel (`python -m build --wheel` → `dist/iassis_auth-1.0.0-py3-none-any.whl`),
copy it into the consumer (e.g. `vendor/`), reference it in `requirements.txt`, and `COPY ./vendor ./vendor` before
`pip install` in the Dockerfile.

---

## Development

```bash
python -m venv .venv
.venv/Scripts/activate          # Windows; `source .venv/bin/activate` elsewhere
pip install -e ".[dev]"
pytest
```

Tests sign tokens with a key generated per run and serve it in place of Keycloak's JWKS, so they need no Keycloak.
Everything else (key cache, key id lookup, signature and claim checks) is PyJWT's real code.

Upgrading from v0.1.0: see [docs/migrating-0.1-to-1.0.md](docs/migrating-0.1-to-1.0.md).
