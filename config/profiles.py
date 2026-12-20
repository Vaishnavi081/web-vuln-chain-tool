"""Profile registry for application adapters."""

from adapters.generic import PROFILE as GENERIC_PROFILE
from adapters.juice_shop import PROFILE as JUICE_SHOP_PROFILE
from adapters.test_fixture import PROFILE as TEST_FIXTURE_PROFILE

APP_PROFILES = {"generic": GENERIC_PROFILE, "juice-shop": JUICE_SHOP_PROFILE,
                "test-fixture": TEST_FIXTURE_PROFILE}


def get_profile(name: str | None) -> dict:
    """Return a known profile, falling back to the generic conventions."""
    return APP_PROFILES.get((name or "generic").lower(), GENERIC_PROFILE)
