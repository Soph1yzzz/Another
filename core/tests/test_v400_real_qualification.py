"""D2 migrated real Lean qualification; disposable pytest database and signing key."""
from test_v386 import hub, test_real_pinned_module_reuse as run_existing
from math_hub.v4_migration import migrate

def test_d2_real_pinned_module_reuse(hub):
    migrate(hub.db)
    run_existing(hub)
