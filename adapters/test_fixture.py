"""Small generic lab fixture adapter for cross-profile tests."""
PROFILE = {
    "adapter": "test-fixture", "registration_domain": "example.test",
    "registration_repeat_field": "password_confirmation", "privilege_fields": (),
    "route_aliases": {}, "token_paths": ("access_token", "token"),
    "registration_fields": ("email", "password", "password_confirmation"),
    "auth_bypass_payload": {"username": "' OR 1=1--", "password": "x"},
    "allow_unsignaled_chains": False,
}
