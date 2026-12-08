"""Tests for the CyberBattleSim adapter (real simulator)."""

from environment.cyberbattle_adapter import CyberBattleAdapter


def test_adapter_initialization():
    adapter = CyberBattleAdapter(attacker_steps_per_turn=2)
    assert adapter.total_node_count == 14  # 10 toy-ctf nodes + 4 decoys
    assert set(adapter.decoy_ids.values()) == {
        "adapt_decoy_0",
        "adapt_decoy_1",
        "adapt_decoy_2",
        "adapt_decoy_3",
    }
    adapter.close()


def test_adapter_reset_discovers_client():
    adapter = CyberBattleAdapter(attacker_steps_per_turn=1)
    adapter.reset(seed=42)
    assert "client" in adapter.owned_node_ids()
    adapter.close()


def test_attacker_turn_returns_real_state():
    adapter = CyberBattleAdapter(attacker_steps_per_turn=3)
    adapter.reset(seed=42)
    turn = adapter.run_attacker_turn()

    assert len(turn.actions) <= 3
    for record in turn.actions:
        assert record.kind in {
            "local_vulnerability",
            "remote_vulnerability",
            "connect",
        }
        assert record.source_node != ""
    # real simulation always reports these fields
    assert turn.owned_node_count >= 1
    assert turn.discovered_node_count >= 1
    adapter.close()


def test_reproducible_attacker_turns():
    a1 = CyberBattleAdapter(attacker_steps_per_turn=4)
    a2 = CyberBattleAdapter(attacker_steps_per_turn=4)
    a1.reset(seed=7)
    a2.reset(seed=7)

    t1 = a1.run_attacker_turn()
    t2 = a2.run_attacker_turn()

    assert [a.kind for a in t1.actions] == [a.kind for a in t2.actions]
    assert t1.total_reward == t2.total_reward
    a1.close()
    a2.close()


def test_expose_decoy_registers_native_vulnerability():
    adapter = CyberBattleAdapter(attacker_steps_per_turn=1)
    adapter.reset(seed=42)

    assert adapter.expose_decoy(0) is True
    library = adapter.environment.vulnerability_library
    assert "DecoyLeak0" in library
    assert library["DecoyLeak0"].outcome.nodes == ["adapt_decoy_0"]

    # exposing the same decoy twice is rejected
    assert adapter.expose_decoy(0) is False
    # out of range indices are rejected
    assert adapter.expose_decoy(99) is False
    adapter.close()
