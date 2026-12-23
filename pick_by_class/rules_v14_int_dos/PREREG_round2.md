# Round 2: fixed before the data is read (2026-12-23)

The rule was changed after round 1 (see the list below), so round 1 says nothing about it. Everything in `PREREG.md` stays as it is, except:

- Rule: `int_dos.py`, `symwalk.py`, `facts.py` of the commit that adds this file. **Both classes** are measured again.
- Development data: folders 00 to 6f, and the five incidents. Measurement: folders **70 to af**, functions whose text does not occur in 00 to 6f; clusters
  that hold any alert of 00 to 6f (old or new rule) are left out. Other threads opened some of these folders for other classes.
- Seed 20261228, at most 150 clusters per class.
- Decoys: those of round 1, in a new order with new ids and fresh grader sessions. One is taken out: d091, whose key "no loop over storage" is
  wrong by its own criterion (a helper searches a list of checkpoints that others can lengthen). That leaves 72 SAFE and 46 VULN. The other
  three SAFE decoys that one grader disputed stay in.
- The result of round 2 is reported whatever it is, and round 1 stays in the README.

Changes since round 1 (each has a test): no alert on `totalSupply -= v` or on a sum over holders when the holder's own slot bounds v; no alert when the
wrap needs an amount near 2^256 that a later loop or transferFrom would have to handle; narrowing casts and 65 to 255 bit sums left out;
initializers recognised by name; mappings that nothing writes are zero; lists filled only by an initializer or only by plain wallets do not count
as open; a time stamp that can be set only once does not count; `balance == balance before - x` in one call does not count.
On the round 1 alerts this drops 27 of 28 wrong ones and 10 of 136 right ones. That is a fit, not a measurement.
