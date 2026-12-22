"""Small generic lab fixture adapter for cross-profile tests."""
PROFILE = {
    "adapter": "test-fixture", "registration_domain": "example.test",
    "login_path": "/login", "login_method": "POST", "login_content_type": "application/json",
    "register_path": "/register", "register_method": "POST",
    "register_content_type": "application/json", "protected_path": "/admin",
    "protected_method": "GET",
    "registration_repeat_field": "password_confirmation", "privilege_fields": ("role",),
    "route_aliases": {}, "token_paths": ("access_token", "token"),
    "registration_fields": ("email", "password", "password_confirmation", "role"),
    "login_fields": ("email", "password"),
    "registration_assertion": {"data.role": "admin"},
    "admin_confirmation": {"json_equals": {"role": "admin"},
                            "body_differs_from_unauthenticated": True},
    "auth_bypass_payload": {"username": "' OR 1=1--", "password": "x"},
    "allow_unsignaled_chains": False,
}
