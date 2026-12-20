"""Default adapter with no application-specific assumptions."""
PROFILE = {
    "adapter": "generic", "registration_domain": "example.com",
    "registration_repeat_field": "repeatPassword", "privilege_fields": (),
    "route_aliases": {}, "token_paths": ("token",), "registration_fields": (),
    "auth_bypass_payload": {}, "allow_unsignaled_chains": False,
}
