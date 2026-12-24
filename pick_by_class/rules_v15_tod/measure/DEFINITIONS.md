# Definitions

Source: `human_gold_v1` definitions with louis's decisions A11 (2026-12-15) and A23 (2026-12-16) of `PREREG_agent_labels_v1.md`.

## TOD
SWC-114. VULNERABLE if an attacker who sees a pending transaction can place another one before, after or around it and so change the
outcome of THIS function for its caller or another user. Counts:
- the ERC20 approve race: approve() overwrites a non-zero allowance with no guard (A11);
- sandwich: a swap, deposit, mint or redeem whose amount depends on state that can be moved in the same block, with no user bound,
  a zero minimum, or a minimum computed on-chain from that same state;
- displacement: a first-come claim, bid or answer, when an observer has an incentive to take it first because the items differ in
  value (A23);
- front-running a price or parameter change that alters what a pending transaction pays or receives.
NOT: a missing deadline alone when a real minimum is enforced; an ERC4626 deposit / mint without minShares unless the code shows that
the share price can be moved within the block (A23); access control, accounting bugs or reentrancy. If the bound may sit in a helper
that is not shown, answer UNSURE (A17).
