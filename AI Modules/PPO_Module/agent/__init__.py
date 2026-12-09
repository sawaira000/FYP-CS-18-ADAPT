"""ADAPT agent package (PPO policy management and inference).

Imports are lazy so `agent.policy` (inference only) works without
CyberBattleSim; `agent.ppo_agent` (training) needs the simulator.
"""

__all__ = ["ADAPTPPOAgent", "ADAPTPolicy"]


def __getattr__(name):
    if name == "ADAPTPPOAgent":
        from agent.ppo_agent import ADAPTPPOAgent
        return ADAPTPPOAgent
    if name == "ADAPTPolicy":
        from agent.policy import ADAPTPolicy
        return ADAPTPolicy
    raise AttributeError(name)
