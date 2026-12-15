# Sub-label `param_bounded_loop` for wave 2 DoS: definition for the taxonomy (2026-12-15)

For the session that builds and rates wave 2 (PREREG_agent_labels_v1 A9). Lock the taxonomy before any A9 batch is rated.
The user's instruction (2026-12-15) is to hold this tag as its own sub-label. It is **not** merged into DoS or DoSGas. Which
class it counts for, if any, is decided by the user before training, never after seeing labels or model results.

## Tag (mechanical, assigned before rating)
A function gets `param_bounded_loop` if a loop in it (for / while / do-while) is bounded by a value the caller passes in: the
length of a parameter array (`i < recipients.length`, with `recipients` a parameter of this function) or a parameter used
directly as the bound (`i < n`). It takes precedence over the other A9 DoS tags (first match wins), and is reported separately.

## Rater text (may be added to the DoS section of DEFINITIONS for items carrying the tag)
The loop in this function is bounded by an argument the caller supplies. Judge only whether OTHER users or the protocol can
be blocked.
- **SAFE** — only the caller's own transaction can run out of gas or revert (too long an array, one bad recipient in their own
  batch), and the failure leaves no shared state blocked.
- **VULN** — the code shows that an attacker can make a shared operation fail or block others. Name the evidence in the note:
  - a keeper, another contract or a protocol path calls this function with an array the attacker can influence (for example,
    entries users registered themselves); or
  - a failure leaves shared state stuck (a queue head not advanced, a lock not released, a round never closed); or
  - one attacker-controlled recipient makes a distribution that others rely on revert.
- **UNSURE** — the code shown does not reveal who calls the function or where the array comes from, so neither case can be
  shown.

The note must say who is blocked and how, or why only the caller is affected.
