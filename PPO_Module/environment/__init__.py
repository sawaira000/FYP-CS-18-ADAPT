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

from environment.adapt_env import ADAPTDeceptionEnv

__all__ = ["ADAPTDeceptionEnv"]
