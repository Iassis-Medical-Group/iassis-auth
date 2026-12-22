from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .config import AuthSettings
from .tokens import InvalidToken, KeysUnavailable, extract_roles, verify_access_token

_bearer = HTTPBearer(auto_error=False, description="Keycloak access token")


def make_require_roles(settings: AuthSettings):
    """Build the FastAPI dependencies that protect routes.

    - `require_roles(["admin"])`: a valid token with any of the listed roles.
    - `require_roles([])` or `require_roles.get_current_claims`: a valid token with at least one of
      this app's roles. The realm is shared by every IASSIS app, so any realm user can get a token
      for this app: a valid token alone doesn't make someone a user of it.
    - `require_roles.get_token_claims`: a valid token, no role needed. Only for routes that must work
      for users without access, like `/api/auth/me`, so the UI can tell them they have none.

    All return the user: `sub`, `preferred_username`, `email`, `name`, `roles`.

    Answers 401 (no or invalid token), 403 (no matching role) or 503 (Keycloak's
    keys unavailable). The dependencies are plain functions, so FastAPI runs them in
    its thread pool and the rare key download never blocks the event loop.
    """

    def get_token_claims(credentials: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> dict:
        if credentials is None:
            raise HTTPException(401, "Not authenticated", headers={"WWW-Authenticate": "Bearer"})
        try:
            claims = verify_access_token(settings, credentials.credentials)
        except KeysUnavailable as exc:
            raise HTTPException(503, "Authentication service unavailable") from exc
        except InvalidToken as exc:
            raise HTTPException(
                401, str(exc), headers={"WWW-Authenticate": 'Bearer error="invalid_token"'}
            ) from exc
        return {
            "sub": claims["sub"],
            "preferred_username": claims.get("preferred_username"),
            "email": claims.get("email"),
            "name": claims.get("name"),
            "roles": extract_roles(settings, claims),
        }

    def get_current_claims(user: dict = Depends(get_token_claims)) -> dict:
        if not user["roles"]:
            raise HTTPException(403, "Authorization failed")
        return user

    def require_roles(roles: list[str]):
        def dependency(user: dict = Depends(get_current_claims)) -> dict:
            if roles and not set(roles) & set(user["roles"]):
                raise HTTPException(403, "Authorization failed")
            return user

        return dependency

    require_roles.get_current_claims = get_current_claims  # type: ignore[attr-defined]
    require_roles.get_token_claims = get_token_claims  # type: ignore[attr-defined]
    return require_roles
