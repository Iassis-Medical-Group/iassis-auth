"""iassis-auth: protect FastAPI routes with Keycloak access tokens.

    from auth import AuthSettings, make_require_roles
"""

from .config import AuthSettings
from .dependencies import make_require_roles
from .models import ErrorResponse
from .tokens import InvalidToken, KeysUnavailable, extract_roles, verify_access_token

__all__ = [
    "AuthSettings",
    "ErrorResponse",
    "InvalidToken",
    "KeysUnavailable",
    "extract_roles",
    "make_require_roles",
    "verify_access_token",
]