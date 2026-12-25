# R2, BadRandomness, attempt 1 (2026-12-25): NO RESULT, the run is not valid
Two blind AI graders (Opus, Sonnet), 146 items: 50 sampled, 96 with a known answer. Protocol: PREREG_R2_C4.md with Addendum 1.

| Mark | Needed | Got | |
|---|---|---|---|
| V, SAFE known items called VULN | at most 6 of 63 each | 0 and 0 | met |
| V, VULN known items missed, whole run | at most 3 of 33 each | 4 and 4 | **not met** |
| V, VULN known items missed, this class | at most 2 of 23 each | 4 and 4 | **not met** |

Because V fails, G1 and G2 give no decision. For the record only: same definite verdict on 44 of 50 (G1 wanted 45), 20 of 50 VULN from both, 24 of 50 SAFE from both. Do not quote these as a result.

## Why, from the graders' notes (seen after scoring, so this is no ground to rescue the run)
- The missed VULN items look badly built by us, not misread. The CrySol label is per contract. In kv_05ea, kv_93f5 and kv_21c8 no caller of the function is on the page; in kv_a150 the number is only a password salt. Three were missed by both graders.
- The definition does not settle who gains when the hash of a future block expires and the draw is made again (c4_05, c4_26).
- Four sampled pages lack the code that uses the number (c4_17, c4_21, c4_23, c4_43); `context_page.py` called them complete.

## Needed for an attempt 2 (new protocol, new sample; not started)
VULN known items proven by running them; a page check that a reachable user of the number is shown; one sentence in the definition on expired hashes.
The 50 sampled functions stay unlabelled, weight 0.
