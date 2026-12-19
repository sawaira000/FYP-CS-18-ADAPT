"""Pre-training check of the attacker model (limits in docs/m3b-plan.md, section 4).

Run from PPO_Module in WSL: python -m evaluation.attacker_check
"""

import logging
import sys
from multiprocessing import Pool
from pathlib import Path

import numpy as np

logging.disable(logging.WARNING)
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT))
P = ["random", "credential_harvester", "data_thief", "lateral_mover"]
NAME = {2: "rotate", 3: "docs", 4: "service"}
MATCH = {"credential_harvester": 2, "data_thief": 3, "lateral_mover": 4}
V = [(0, 0)] + [(a, k) for a in (2, 3, 4) for k in (3, 6, 10)]


def work(j):
    (a, k), prof, seed = j
    import torch

    torch.set_num_threads(1)
    from environment.adapt_env import ADAPTDeceptionEnv
    from environment.reward_function import ADAPTRewardFunction

    from evaluation.baseline import BASELINE_POLICIES

    env = ADAPTDeceptionEnv(
        attacker_model="v2",
        reward_weights=ADAPTRewardFunction.from_yaml(ROOT / "config/reward_config.yaml").weights,
    )
    rew, obs, steps = [], [], []
    for e in range(100):
        o, _ = env.reset(seed=seed + e, options={"profile": prof})
        pol = BASELINE_POLICIES["setup_playbook"]()
        tot = 0
        t = 0
        done = False
        n = 0
        while not done:
            act = pol.act(o)
            if act == 0 and a:
                n += 1
                if n % k == 0:
                    act = a
            o, r, te, tr, _ = env.step(act)
            tot += r
            t += 1
            done = te or tr
            if t >= 15 and not a:
                obs.append(np.r_[o, e])
        rew.append(tot)
        steps.append(t)
    return j, rew, np.array(obs), np.mean(steps)


if __name__ == "__main__":
    with Pool(6) as pool:
        res = pool.map(work, [(v, p, s) for s in (50000, 60000) for v in V for p in P], chunksize=1)
    r = {j: np.array(x) for j, x, _, _ in res}
    print("mean reward, seeds 60000+")
    print(" " * 12 + "".join(f"{p:>22s}" for p in P))
    for v in V:
        print(
            f"{(NAME[v[0]] + '_k' + str(v[1])) if v[0] else 'playbook':12s}"
            + "".join(f"{r[v, p, 60000].mean():22.1f}" for p in P)
        )
    print(
        "episode length playbook",
        {j[1]: round(length, 1) for j, _, _, length in res if j[0] == (0, 0) and j[2] == 60000},
    )
    ci = lambda d: (d.mean(), 1.984 * d.std(ddof=1) / 10)
    for p in P:
        best = {a: max([(a, k) for k in (3, 6, 10)], key=lambda v: r[v, p, 50000].mean()) for a in (2, 3, 4)}
        for a in (2, 3, 4):
            print(
                f"{p:22s} {NAME[a]:8s}k{best[a][1]:<3d} - playbook %+6.1f +- %4.1f"
                % ci(r[best[a], p, 60000] - r[(0, 0), p, 60000])
            )
        if p in MATCH:
            for a in (2, 3, 4):
                if a != MATCH[p]:
                    print(
                        f"   matching - {NAME[a]:8s} %+6.1f +- %4.1f"
                        % ci(r[best[MATCH[p]], p, 60000] - r[best[a], p, 60000])
                    )
    D = {s: [(j[1], o) for j, _, o, _ in res if j[0] == (0, 0) and j[2] == s] for s in (50000, 60000)}
    import torch

    def xy(s):
        return (
            np.vstack([o[:, :12] for _, o in D[s]]),
            np.concatenate([[P.index(p)] * len(o) for p, o in D[s]]),
        )

    (Xa, ya), (Xb, yb) = xy(50000), xy(60000)
    torch.manual_seed(0)
    net = torch.nn.Sequential(
        torch.nn.Linear(12, 64),
        torch.nn.Tanh(),
        torch.nn.Linear(64, 64),
        torch.nn.Tanh(),
        torch.nn.Linear(64, 4),
    )
    w = torch.tensor(len(ya) / (4 * np.bincount(ya, minlength=4)), dtype=torch.float32)
    opt = torch.optim.Adam(net.parameters(), 3e-3, weight_decay=1e-4)
    X = torch.tensor(Xa, dtype=torch.float32)
    Y = torch.tensor(ya)
    for _ in range(600):
        opt.zero_grad()
        torch.nn.functional.cross_entropy(net(X), Y, weight=w).backward()
        opt.step()
    pred = net(torch.tensor(Xb, dtype=torch.float32)).argmax(1).numpy()
    cm = np.array([[np.mean(pred[yb == i] == k) for k in range(4)] for i in range(4)])
    print("confusion (rows = true)\n", cm.round(2))
    print("balanced accuracy", cm.diagonal().mean().round(3))
