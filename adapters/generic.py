"""Default adapter with no application-specific assumptions."""
PROFILE = {
    "adapter": "generic", "registration_domain": "example.com",
    "registration_repeat_field": None, "privilege_fields": (),
    "route_aliases": {}, "token_paths": ("token",), "registration_fields": (),
    "registration_identity_field": "email", "registration_password_field": "password",
    "login_identity_field": "email", "login_password_field": "password",
    "privilege_values": {},
    "auth_header": "Authorization", "auth_prefix": "Bearer ",
    "jwt_workflow": None,
    "auth_bypass_payload": {}, "allow_unsignaled_chains": False,
}
