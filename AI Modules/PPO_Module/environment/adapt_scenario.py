"""ADAPT simulation scenario built on native CyberBattleSim machinery.

Layer classification (see docs/environment.md):

- NATIVE: the base network is the CyberBattleSim `toy_ctf` sample; decoy
  nodes are authored with the very same `model.NodeInfo`,
  `model.ListeningService`, `model.VulnerabilityInfo` and
  `model.LeakedCredentials` primitives that the simulator uses for its
  own nodes. The simulator processes them with its regular discovery,
  credential and lateral-movement code paths. Identifiers are inferred
  natively via `model.infer_constants_from_nodes`.
- ADAPT CUSTOM: the *content* of the decoy nodes (which services they
  impersonate, which fake credentials they accept, which "leaks" they
  plant) is ADAPT-authored scenario data, not part of upstream
  CyberBattleSim. The `DecoyLeak{i}` placeholders on the client node are
  no-op vulnerabilities whose entries in the live environment's global
  library are (re)defined only when ADAPT exposes the corresponding
  decoy (see environment/cyberbattle_adapter.py); because the library
  takes precedence over per-node vulnerabilities in the simulator's
  resolution order, exposure switches the leak on.

No real infrastructure is involved anywhere in this file.
"""

from __future__ import annotations

from typing import Dict, Tuple

from cyberbattle._env.cyberbattle_env import AttackerGoal, DefenderGoal
from cyberbattle._env.cyberbattle_env import CyberBattleEnv
from cyberbattle.samples.toyctf import toy_ctf
from cyberbattle.simulation import model as m

# Number of decoy nodes available in the ADAPT decoy pool. Each
# `expose_new_decoy` action enables the next one.
DECOY_POOL_SIZE = 4

# Ports impersonated by decoy services. Both are guaranteed to be in the
# toy-ctf identifier set (used by existing node services).
DECOY_PORTS = ["HTTPS", "SSH"]


def _leak_placeholder(decoy_id: str) -> m.VulnerabilityInfo:
    """No-op local vulnerability registered so that `DecoyLeak{index}`
    exists in the scenario's identifier set. The real leak (pointing at
    the decoy) is injected into the live environment's global
    vulnerability library only when ADAPT exposes the decoy."""
    return m.VulnerabilityInfo(
        description=f"ADAPT decoy leak slot for {decoy_id} (inactive)",
        type=m.VulnerabilityType.LOCAL,
        outcome=m.LeakedNodesId([]),
        reward_string="decoy leak slot (inactive)",
        cost=1.0,
    )


def _decoy_node(index: int) -> Tuple[m.NodeID, m.NodeInfo]:
    """Author decoy node `index` using native model primitives.

    The decoy exposes:
    - a listening service accepting a fake credential (`adapt_fake_cred_{i}`)
      so that a successful `connect` (lateral movement) is possible once
      the credential has been leaked to the attacker;
    - a remote vulnerability leaking that fake credential, so the attacker
      can discover it exactly the way it discovers native credentials;
    - `DecoyDoc{index}` remote vulnerability slots, inactive until ADAPT
      updates the planted fake documents (then a `CustomerData` outcome).
    """
    node_id: m.NodeID = f"adapt_decoy_{index}"
    fake_credential = f"adapt_fake_cred_{index}"
    port = DECOY_PORTS[index % len(DECOY_PORTS)]

    node_info = m.NodeInfo(
        services=[
            m.ListeningService(port, allowedCredentials=[fake_credential]),
            m.ListeningService("SSH", allowedCredentials=[fake_credential]),
        ],
        firewall=m.FirewallConfiguration(
            incoming=[
                m.FirewallRule("HTTPS", m.RulePermission.ALLOW),
                m.FirewallRule("SSH", m.RulePermission.ALLOW),
            ],
            outgoing=[],
        ),
        value=25 + 10 * index,
        properties=["DecoyHost", f"CTFFLAG:FakeDocumentSet{index}"],
        vulnerabilities=dict(
            ScanDecoyShare=m.VulnerabilityInfo(
                description="Browse the decoy file share and find a planted "
                "credential (ADAPT decoy content)",
                type=m.VulnerabilityType.REMOTE,
                outcome=m.LeakedCredentials(
                    credentials=[
                        m.CachedCredential(
                            node=node_id, port=port, credential=fake_credential
                        )
                    ]
                ),
                reward_string="Decoy share revealed a reusable credential",
                cost=1.0,
            ),
            ReadFakeDocument=m.VulnerabilityInfo(
                description="Open a planted fake document (ADAPT decoy content)",
                type=m.VulnerabilityType.REMOTE,
                outcome=m.CustomerData(),
                reward_string="Attacker opened a planted fake document",
                cost=1.0,
            ),
            **{
                f"DecoyDoc{i}": m.VulnerabilityInfo(
                    description=f"Fake document slot {i} (inactive until ADAPT "
                    "updates documents)",
                    type=m.VulnerabilityType.REMOTE,
                    outcome=m.LeakedNodesId([]),
                    reward_string="fake document slot (inactive)",
                    cost=1.0,
                )
                for i in range(DECOY_POOL_SIZE)
            },
        ),
    )
    return node_id, node_info


def new_adapt_environment() -> m.Environment:
    """Return a fresh native `model.Environment` for the ADAPT scenario.

    The network is the toy-ctf topology plus the (not yet exposed) ADAPT
    decoy nodes and leak slots. Identifiers are re-inferred over the full
    node set so that every ADAPT vulnerability ID has a native index.

    Decoys are unreachable by the attacker until ADAPT exposes them: the
    only pointers at decoy nodes are the (inactive) leak slots and the
    decoys' own share-scan vulnerability, which the attacker can only
    run once the decoy node has been discovered.
    """
    nodes: Dict[m.NodeID, m.NodeInfo] = {
        node_id: node_info
        for node_id, node_info in toy_ctf.nodes.items()
    }

    # register the leak slots on the (initially owned) client node
    client_vulnerabilities = dict(nodes["client"].vulnerabilities)
    for index in range(DECOY_POOL_SIZE):
        client_vulnerabilities[f"DecoyLeak{index}"] = _leak_placeholder(
            f"adapt_decoy_{index}"
        )
    nodes["client"] = m.NodeInfo(
        services=nodes["client"].services,
        value=nodes["client"].value,
        properties=nodes["client"].properties,
        vulnerabilities=client_vulnerabilities,
        agent_installed=True,
        reimagable=False,
        firewall=nodes["client"].firewall,
    )

    for index in range(DECOY_POOL_SIZE):
        node_id, node_info = _decoy_node(index)
        nodes[node_id] = node_info

    library: Dict[m.VulnerabilityID, m.VulnerabilityInfo] = dict(
        toy_ctf.global_vulnerability_library
    )
    node_items = list(nodes.items())
    identifiers = m.infer_constants_from_nodes(node_items, library)

    return m.Environment(
        network=m.create_network(nodes),
        vulnerability_library=library,
        identifiers=identifiers,
    )


def new_adapt_cyberbattle_env(
    maximum_node_count: int = 24,
    maximum_total_credentials: int = 100,
) -> CyberBattleEnv:
    """Build the CyberBattleEnv instance used by the ADAPT adapter.

    `throws_on_invalid_actions=False` so that a scripted attacker probing
    unknown territory yields the native negative-reward outcomes instead
    of exceptions.
    """
    return CyberBattleEnv(
        initial_environment=new_adapt_environment(),
        maximum_total_credentials=maximum_total_credentials,
        maximum_node_count=maximum_node_count,
        maximum_discoverable_credentials_per_action=8,
        attacker_goal=AttackerGoal(own_atleast=6),
        defender_goal=DefenderGoal(eviction=False),
        throws_on_invalid_actions=False,
    )


def decoy_pool() -> Dict[int, m.NodeID]:
    """IDs of the decoy nodes in the scenario, by pool index."""
    return {i: f"adapt_decoy_{i}" for i in range(DECOY_POOL_SIZE)}
