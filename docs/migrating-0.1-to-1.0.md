# Migrating an app from iassis-auth v0.1.0 to v1.0.0

v0.1.0 kept usernames and password hashes in the app's database and issued its own JWTs.
v1.0.0 leaves login to Keycloak: the browser UI logs in to Keycloak and sends Keycloak's access token as
`Authorization: Bearer`, and this library only checks it.

What stays the same: routes still use `require_roles([...])` and `require_roles.get_current_claims`, and the browser
still sends a Bearer token. Only who issues the token changes.

What changes in meaning: `require_roles.get_current_claims` and `require_roles([])` now also need **at least one of the
app's roles** (403 otherwise). In v0.1 every token belonged to one of the app's own users. Now the Keycloak realm is
shared by every IASSIS app, so any realm user can get a token for this app.

Versions 0.2–0.5 (cookie-based Keycloak login) were never released to apps and are skipped.

## Removed

| v0.1.0 | v1.0.0 |
|---|---|
| `create_auth_router` (`/login`, `/refresh`, ...) | gone: the UI logs in to Keycloak directly |
| `make_password_hasher`, `PasswordHasher` | gone: Keycloak keeps the passwords |
| `UserRecord`, `get_user_fn` | gone: users live in Keycloak |
| `InLogin`, `TokenResponse` | gone |
| `create_access_token`, `create_refresh_token`, `decode_token` | `verify_access_token`, `extract_roles` |
| JWT secret settings | `AUTH_KEYCLOAK_URL`, `AUTH_KEYCLOAK_REALM`, `AUTH_AUDIENCE`, `AUTH_ALLOWED_AZP` |

## Steps, per app

1. **Keycloak:** create the app's clients (`<app>-web` public + audience mapper, `<app>` for the audience and any
   service account), and its roles. See the README's "Keycloak side".
2. **Users:** create each existing user in Keycloak with the same role names, as client roles of the `<app>` client, so `require_roles([...])` calls need no
   change. Passwords can't be copied from the old hashes: users set a new one (Keycloak's "Update password" required
   action) unless a password-import step is added to Keycloak.
3. **Backend:**
   - bump the pin to `@v1.0.0`
   - drop the `create_auth_router` include and `make_password_hasher`
   - set the `AUTH_*` env vars
   - keep `require_roles = make_require_roles(settings)`
4. **Route code:**
   - check what routes read from the returned `user`. v1.0.0 returns `sub`, `preferred_username`, `email`, `name`,
     `roles`. Code that used a database id or another field must look it up (e.g. by `sub` or `email`).
   - switch `/api/auth/me` (or whatever the UI calls to load the user) to `require_roles.get_token_claims`, so a user
     with no role gets their (empty) roles instead of a 403. The UI then shows "no access" with a logout button.
5. **Frontend:**
   - log in with an OIDC library (`oidc-client-ts` or `keycloak-js`): public client, PKCE
   - keep tokens in memory only
   - add `Authorization: Bearer` to API calls
   - log out through Keycloak's end-session endpoint
6. **Remove** the old login page and the password fields from the app's database once every user has moved.
