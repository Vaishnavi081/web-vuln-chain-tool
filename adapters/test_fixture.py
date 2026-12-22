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
    # This contract describes request/response shapes for local, two-account
    # BOLA tests. Live targets need an explicit app profile with matching
    # observed routes before this workflow can be proposed.
    "idor_workflow": {
        "register_path": "/register",
        "login_path": "/login",
        "create_path": "/objects",
        "object_path": "/objects/{object_id}",
        "email_field": "email",
        "password_field": "password",
        "auth_header": "Authorization",
        "auth_prefix": "Bearer ",
        "token_path": "access_token",
        "principal_id_path": "principal_id",
        "principal_role_path": "principal_role",
        "object_id_path": "id",
        "owner_id_path": "ownerId",
        "marker_path": "label",
        "marker_field": "label",
    },
    "auth_bypass_payload": {"username": "' OR 1=1--", "password": "x"},
    "allow_unsignaled_chains": False,
}
