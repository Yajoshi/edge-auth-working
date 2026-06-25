# Edge Auth Working Demo

This project implements the exact behavior requested:

1. **Very first time:** do not start Keycloak. FE shows **PAM login**. Any non-empty username/password works for demo.
2. **Start Keycloak:** BFF detects Keycloak OIDC readiness. FE redirects to **Keycloak login**.
3. **Stop Keycloak after it was healthy:** FE shows **Emergency PAM login only**. Only `emergencyadmin / admin123` works.
4. Dashboard shows decoded JWT, `security_level`, mapped role, BFF validation, token refresh for Keycloak.

## Run Phase 0 - PAM only

```bash
docker compose down --remove-orphans
docker compose up --build bff frontend
```

Open: http://localhost:5173

Login with any non-empty values, for example:

```text
admin / password
```

## Start Keycloak

In another terminal:

```bash
docker compose --profile keycloak up -d keycloak
```

Wait 15-30 seconds, then open:

```text
http://localhost:8080/admin
```

Admin login:

```text
admin / admin
```

React app login:

```text
test / test
```

The token includes:

```json
"security_level": "mngr"
```

Mapped role:

```text
mngr -> DEVICE_OPS_MANAGER
```

## Stop Keycloak to test emergency mode

```bash
docker compose stop keycloak
```

Logout/refresh FE. Emergency login appears.

Emergency credentials:

```text
emergencyadmin / admin123
```

## Reset lifecycle state back to first-time PAM

```bash
curl -X POST http://localhost:3000/api/admin/reset-state
```

or remove the volume:

```bash
docker compose down -v
```

## Important endpoints

```bash
curl http://localhost:3000/api/auth/config
curl http://localhost:3000/api/auth/keycloak/status
```

## Notes

Chrome extension error `No Listener: tabs:outgoing.message.ready` is not from this app.
