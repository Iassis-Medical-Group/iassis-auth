from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class AuthSettings(BaseSettings):
    """Which Keycloak access tokens this API accepts.

    All fields come from env vars with the `AUTH_` prefix (e.g. `AUTH_KEYCLOAK_URL`).
    Load once per process and pass the same instance to `make_require_roles`.
    """

    # --- Keycloak ---
    # Must match the `iss` claim in tokens exactly: `{keycloak_url}/realms/{keycloak_realm}`.
    keycloak_url: str
    keycloak_realm: str

    # --- which tokens are for this API ---
    # The `aud` value that marks a token as meant for this API (e.g. `methub`).
    audience: str
    # Comma-separated client ids allowed to have requested the token (`azp`), e.g. `methub-web`.
    allowed_azp: str

    # --- roles ---
    # `resource`: this app's client roles, `resource_access[audience].roles` (each app has its own).
    # `realm`: `realm_access.roles` (shared by every app in the realm). `both`: union.
    roles_source: Literal["realm", "resource", "both"] = "resource"
    # Comma-separated role names to drop. `default-roles-<realm>` is always dropped too.
    roles_exclude: str = "offline_access,uma_authorization"

    # --- token checks ---
    # NTP/Clock Drift buffer when checking `exp` / `iat`.
    leeway_seconds: int = 30

    model_config = SettingsConfigDict(env_prefix="AUTH_", env_file=".env", extra="ignore")

    @property
    def issuer(self) -> str:
        return f"{self.keycloak_url.rstrip('/')}/realms/{self.keycloak_realm}"

    @property
    def jwks_url(self) -> str:
        return f"{self.issuer}/protocol/openid-connect/certs"

    @property
    def allowed_azp_set(self) -> set[str]:
        return {c.strip() for c in self.allowed_azp.split(",") if c.strip()}

    @property
    def roles_exclude_set(self) -> set[str]:
        names = {r.strip() for r in self.roles_exclude.split(",") if r.strip()}
        names.add(f"default-roles-{self.keycloak_realm}")
        return names
