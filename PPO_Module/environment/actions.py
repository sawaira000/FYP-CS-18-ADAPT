"""ADAPT deception action ids and names.

Kept free of CyberBattleSim imports so the backend (and agent/policy.py)
can serve a trained policy without the simulator installed.
"""

MAINTAIN_DECEPTION = 0
EXPOSE_NEW_DECOY = 1
ROTATE_FAKE_CREDENTIALS = 2
UPDATE_FAKE_DOCUMENTS = 3
CHANGE_DECOY_SERVICE = 4
INCREASE_MONITORING = 5

ACTION_NAMES = {
    MAINTAIN_DECEPTION: "maintain_deception",
    EXPOSE_NEW_DECOY: "expose_new_decoy",
    ROTATE_FAKE_CREDENTIALS: "rotate_fake_credentials",
    UPDATE_FAKE_DOCUMENTS: "update_fake_documents",
    CHANGE_DECOY_SERVICE: "change_decoy_service",
    INCREASE_MONITORING: "increase_monitoring",
}

MAX_MONITORING_LEVEL = 3
