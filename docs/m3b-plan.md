# M3b plan: more realistic simulated attackers

**Status:** APPROVED and carried out 2026-12-19. Results: `docs/model-card-ppo.md`. SC-4 met in the simulator.
**Why:** SC-4 is not met (8 % of actions change between attackers, 10 % needed). The supervisor agreed to improve the
simulator and retrain, if the change is sound (reported by the user, 2026-12-19).

## 1. What is wrong in the simulator now (read from the code)
1. **Old decoys keep paying.** An attacker can open the same fake document or scan the same decoy again and again, and
   every contact earns the agent full reward. So waiting is nearly always good.
2. **Attackers have no memory and never lose interest.** A profile is only a fixed set of weights for choosing actions
   (`ATTACKER_PROFILES`). Nothing the defender does changes what the attacker wants.
3. **Fresh content barely matters.** New documents or credentials add options, but the old ones work just as well.
   Only the reuse of a rotated credential gives a special reward.

## 2. Proposed changes (attacker behaviour only)
| # | Rule | Real-world reason |
|---|---|---|
| 1 | **Memory:** an attacker who has taken a lure (read a document, harvested a credential, logged in to a service) does not take the same one again. | Nobody steals the same file twice. |
| 2 | **Goal:** each attacker values one kind of lure. Data thief: documents. Credential harvester: credentials. Lateral mover: reachable services. Random: no preference. | Attackers work towards an objective. |
| 3 | **Losing interest:** when no fresh lure of the wanted kind is left, the attacker turns from the decoys to the real machines. | A decoy with nothing new looks useless or suspicious. |
| 4 | **Renewal:** the matching deception action makes the lure fresh again (update documents, rotate credentials, change service). The wrong action does not help. | This is what adaptive deception is for. |

**Kept the same:** the 6 actions, the 12 inputs, the network and all reward weights. The current simulator stays
available as version 1, so old results can still be repeated.

**Numbers fixed before training:** decoys with nothing new are chosen 0.2 times as often (tested later with 0.05 and
0.5). The v1 action weights of each profile are unchanged. Changed content is noticed at once (simplification).

## 3. Rules that keep it honest
1. The attacker rules and their numbers are fixed, with reasons, **before** any training. They are not changed
   afterwards because of the agent's SC-4 result.
2. The random attacker stays as a control: the agent should not need a special strategy for it.
3. SC-4 keeps the same strict rule: p < 0.05 **and** ≥ 10 % of actions different.
4. One final test with **500** episodes per attacker on unused seeds. Last time 100 episodes were too few.
5. New extra check, reported but not a pass criterion: does adapting **pay**? The agent is compared with the static
   setup playbook.
6. The "lose interest" strength is an assumption, so the final agent is also tested with a weaker and a stronger value.

## 4. Steps
1. Build the new attacker rules with tests.
2. **Check before training**, with scripted strategies: does the matching action really help its attacker, and can the
   attacker type be recognised from the 12 inputs? If either answer is no, stop and report instead of training.
   Limits, written down before any result was seen:
   - *Action helps:* for each of the three goal attackers, the best schedule of the matching action (every 3, 6 or 10
     steps, chosen on seeds 50000+) beats the static playbook on seeds 60000+ (95 % CI above 0) and beats the best
     schedule of either wrong action.
   - *Recognisable:* a simple classifier guesses the attacker type from one observation (step 15 or later, static
     playbook running) with at least 50 % balanced accuracy on unseen episodes. Chance is 25 %.
3. Short tuning runs, then 3 runs of 300,000 steps (CPU, new files only).
4. Choose the agent on development seeds (rule fixed before the full runs: highest mean reward among those that meet
   the criteria), run the final test once, export it.
5. Update the model card, a new ADR, reports and history. Switch the active agent only if it is better.

## 5. Risks and limits
- The target may still be missed. That would be reported as it is.
- The 12 inputs may not show the attacker type clearly enough. Adding inputs would also change the shared data format
  and the LightGBM bridge, so that would need a separate approval.
- A pass would show that the agent **can learn** to adapt when attackers behave this way. It would not prove that real
  attackers do. Evidence for that can only come from the lab (M10).
- Old and new scores cannot be compared directly; baselines are measured again in the new version.

## 6. Approval needed
1. The attacker changes in section 2.
2. The training: short tuning runs plus 3 runs of 300,000 steps on CPU.
