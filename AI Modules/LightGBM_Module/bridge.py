"""
ADAPT — LightGBM -> PPO Bridge
================================
Entry point the FastAPI backend calls for every window of decoy events.

Flow
----
1. Raw Windows event records of one window arrive (list of dicts / DataFrame).
2. LightGBM measures the behaviour, classifies the attack phase and computes
   a risk score (for alerts and the dashboard).
3. The same events, in canonical form, update the session's
   LiveSessionObserver (PPO_Module/environment/live_observation.py), which
   builds the 12 PPO inputs with the meaning used in training.
4. The active PPO policy (PPO_Module/models/ACTIVE_RUN, NumPy only) returns
   the deception action to apply.
5. One combined result dict goes back to the backend / dashboard.

Usage
-----
    from bridge import ADAPTBridge
    bridge = ADAPTBridge(total_nodes=14, decoy_hosts={"fs-decoy-01"})
    result = bridge.run(events, session_id="s1", exposed_decoys=1, monitoring_level=2)
    result["lgbm"]             # classification + risk
    result["ppo"]              # deception decision (None if no active policy)
    result["ppo_observation"]  # what the decision was based on
    result["alert"]            # one-line alert for the dashboard
    bridge.end_session("s1")

torch, stable-baselines3 and CyberBattleSim are NOT needed.

Standalone test:   python bridge.py --test
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Union

import pandas as pd
from pydantic import ValidationError

from adapt_core.enums import LogSource
from adapt_core.events import CanonicalEvent
from adapt_core.mapping import flag_honeytokens, map_windows_event

MODULE_ROOT = Path(__file__).resolve().parent
PPO_ROOT = MODULE_ROOT.parent / "PPO_Module"
sys.path.insert(0, str(MODULE_ROOT))
sys.path.insert(1, str(PPO_ROOT))

from agent.numpy_policy import NumpyPolicy, load_active_policy  # noqa: E402  (PPO_Module)
from environment.live_observation import ControllerState, LiveSessionObserver  # noqa: E402  (PPO_Module)
from feature_engineering import normalize_events  # noqa: E402
from predict import ADAPTPredictor, demo_events  # noqa: E402

LOGGER = logging.getLogger(__name__)


def to_canonical(
    raw: Union[List[dict], pd.DataFrame],
    decoy_hosts: Iterable[str] = (),
    honey_accounts: Iterable[str] = (),
    honey_resources: Iterable[str] = (),
) -> List[CanonicalEvent]:
    """Raw Windows records -> canonical events. Broken records are skipped with a warning."""
    frame = normalize_events(pd.DataFrame(raw) if isinstance(raw, list) else raw)
    decoys = {h.lower().split(".")[0] for h in decoy_hosts}

    def text(value, limit: int) -> Optional[str]:
        return value.strip()[:limit] or None if isinstance(value, str) else None

    events = []
    for row in frame.itertuples(index=False):
        channel = row.channel.lower()
        source = (LogSource.SYSMON if "sysmon" in channel
                  else LogSource.POWERSHELL if "powershell" in channel else LogSource.WINDOWS_SECURITY)
        logon = {"LogonType": int(row.logon_type)} if pd.notna(row.logon_type) else {}
        mapped = map_windows_event(int(row.event_id), row.channel, logon)
        src_ip = text(row.src_ip, 64)
        try:
            event = CanonicalEvent(
                ts=row.timestamp.to_pydatetime(),
                source=source,
                host=row.host or "unknown",
                event_type=mapped.event_type,
                outcome=mapped.outcome,
                native_event_id=mapped.native_event_id,
                src_ip=None if src_ip in (None, "-") else src_ip,
                account=text(row.user, 256),
                resource=text(row.share_name, 1024) or text(row.object, 1024) or text(row.image, 1024),
                command=text(row.command, 4096),
                decoy_id=row.host if row.host in decoys else None,
            )
        except ValidationError as exc:
            LOGGER.warning("Skipping event %s: %d invalid field(s)", row.event_id, exc.error_count())
            continue
        events.append(flag_honeytokens(event, honey_accounts, honey_resources))
    return events


class ADAPTBridge:
    """Ties LightGBM and PPO together. Load once; keeps running totals per attacker session."""

    def __init__(
        self,
        lgbm_model_path: Optional[Path] = None,
        ppo_policy: Optional[NumpyPolicy] = None,
        *,
        total_nodes: int = 14,
        decoy_pool_size: int = 4,
        decoy_hosts: Iterable[str] = (),
        honey_accounts: Iterable[str] = (),
        honey_resources: Iterable[str] = (),
    ):
        self._lgbm = ADAPTPredictor(lgbm_model_path)
        self.total_nodes = total_nodes
        self.decoy_pool_size = decoy_pool_size
        self._decoys = (tuple(decoy_hosts), tuple(honey_accounts), tuple(honey_resources))
        self._sessions: Dict[str, LiveSessionObserver] = {}
        self._ppo = ppo_policy
        if self._ppo is None:
            try:
                self._ppo = load_active_policy()
                LOGGER.info("PPO policy ready: %s", self._ppo.model_version)
            except FileNotFoundError as exc:  # a failed hash check is NOT caught
                LOGGER.warning("%s. Bridge returns LightGBM results only.", exc)

    @property
    def ppo_available(self) -> bool:
        return self._ppo is not None

    def end_session(self, session_id: str) -> None:
        """Forget a finished session (call when the attacker session closes)."""
        self._sessions.pop(session_id, None)

    def run(
        self,
        events: Union[List[dict], pd.DataFrame],
        *,
        session_id: str,
        previous_action: int = 0,
        exposed_decoys: int = 0,
        monitoring_level: int = 0,
        last_action_success: bool = True,
    ) -> dict:
        state = ControllerState(previous_action=previous_action, last_action_success=last_action_success,
                                exposed_decoys=exposed_decoys, monitoring_level=monitoring_level)
        lgbm = self._lgbm.predict_events(events)
        lgbm.pop("ppo_observation", None)  # log-count proxy; not what PPO was trained on

        observer = self._sessions.setdefault(
            session_id, LiveSessionObserver(self.total_nodes, self.decoy_pool_size))
        observation = observer.observe(to_canonical(events, *self._decoys), state)
        ppo = self._ppo.decide(observation) if self._ppo is not None else None

        action = ppo["action_name"] if ppo else "N/A"
        ad = f" | AD attack={lgbm['ad_attack']}" if "ad_attack" in lgbm else ""
        alert = (f"[{lgbm['risk_level']}] phase={lgbm['attack_phase_name']} "
                 f"(confidence={lgbm['confidence']:.2f}, risk={lgbm['risk_score']:.2f})"
                 f"{ad} | ADAPT action={action}")
        return {"lgbm": lgbm, "ppo": ppo, "ppo_observation": [round(float(v), 4) for v in observation],
                "alert": alert}


def _smoke_test() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    bridge = ADAPTBridge(decoy_hosts={"FS-DECOY-01"}, honey_accounts={"svc_sql_backup"})
    result = bridge.run(demo_events(), session_id="demo", previous_action=1, exposed_decoys=1,
                        monitoring_level=1)
    lg, ppo = result["lgbm"], result["ppo"]
    print("\n" + "=" * 60)
    print("  ADAPT bridge — smoke test")
    print("=" * 60)
    print(f"  LightGBM phase : {lg['attack_phase_name']} ({lg['confidence']:.2f})")
    print(f"  Risk           : {lg['risk_score']:.2f} ({lg['risk_level']})")
    print(f"  PPO obs[12]    : {result['ppo_observation']}")
    if ppo:
        print(f"  PPO action     : {ppo['action_name']} (p={ppo['policy_probability']:.2f}, {ppo['model_version']})")
    else:
        print("  PPO action     : (no active PPO run)")
    print(f"  Alert          : {result['alert']}")
    print("=" * 60)


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--test", action="store_true")
    if ap.parse_args().test:
        _smoke_test()
    else:
        ap.print_help()
