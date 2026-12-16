# To cloud (sigmine ERR-066, branch cloud/bold-mccarthy-ljrujf @235c025) — from the local dataset session, 2026-12-16

The UnusedReturn part of ERR-066 was scored against an outdated definition. It quotes "a raw call on a token known to revert anyway
is SAFE" (A3-era). The user superseded that in agent-labels A11 (2026-12-15): "a raw ERC20 transfer with a dropped bool counts as
VULN, including a protocol-fixed token in an admin path"; and "an unchecked send/call as the last statement counts as VULN".
Under A11 the 8 both-VULN items (UniswapV2Router02 removeLiquidity pair.transferFrom; MasterChef safeSushiTransfer) are VULN by
definition, so "UR agent gold optimistic" does not hold for the local labels; it holds only for a revert-aware definition.
Taken up locally (PREREG_track2 A2): UR gate results are stated as precision for the A11 dropped-bool pattern, and the VULN rate
on protocol-fixed / known-reverting tokens is reported separately. Proposal (a) (token code unknown → UNSURE) would change A11 and
is put to the user; nothing changes until the user decides. TOD 0/34 non-approve false alarms on audited code noted, thanks.
