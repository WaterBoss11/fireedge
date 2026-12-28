"""[NEW DRAFT] FoxEdge named profiles (metadata only). See docs/BOSS_SESSION_LOG.md."""
from .schema import ProfileError, validate            # noqa: F401
from .store import ProfileBusy, ProfileStore, StoreError, app_data_dir, badges, default_profiles   # noqa: F401
