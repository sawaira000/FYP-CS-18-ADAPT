"""ADAPT environment package.

The environment implements the ADAPT deception-control problem on top of
Microsoft CyberBattleSim. Three clearly separated layers exist:

1. Native CyberBattleSim functionality (attacker simulation, node/credential
   model, discovery, lateral movement, defender actions).
2. Custom ADAPT simulation logic (decoy authoring, credential rotation,
   fake documents, monitoring abstraction).
3. Future real-infrastructure integration (see docs/integration.md).

Nothing in this module touches real servers, credentials or decoy resources.
"""

__all__ = ["ADAPTDeceptionEnv"]


def __getattr__(name):
    # Lazy import: `environment.actions` / `environment.observation_builder`
    # must stay importable without CyberBattleSim (backend inference).
    if name == "ADAPTDeceptionEnv":
        from environment.adapt_env import ADAPTDeceptionEnv
        return ADAPTDeceptionEnv
    raise AttributeError(name)
