"""OWASP Juice Shop reference adapter."""
PROFILE = {
    "adapter": "juice-shop", "registration_domain": "juice-sh.op",
    "registration_repeat_field": "repeatPassword", "privilege_fields": ("role", "isAdmin"),
    "route_aliases": {"/user/login": "/rest/user/login", "/login": "/rest/user/login",
                      "/api/login": "/rest/user/login", "/register": "/api/Users",
                      "/user/register": "/api/Users", "/api/register": "/api/Users"},
    "token_paths": ("authentication.token", "token"),
    "registration_fields": ("email", "username", "password", "repeatPassword", "role", "isAdmin"),
    "auth_bypass_payload": {"email": "' OR '1'='1", "password": "x", "username": "' OR '1'='1"},
    "allow_unsignaled_chains": True,
}
