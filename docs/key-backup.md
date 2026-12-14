# Key backup

The device key is generated inside the secure element and never leaves it
over the link ([key-management.md](key-management.md)). Without a backup, a
broken or lost device means a lost key: every target that trusts it has to
enrol a new one. Since v0.16 the secure element can show its key as
**Shamir shares** on its own display, and read shares back on its own
encoder (threat T17 in the [threat model](threat-model.md)).

Any `threshold` shares give the key back; fewer give no information about
it. With a 2-of-3 backup, one share can be lost and one can be stolen
without losing or leaking the key. Keep the shares apart (different
people, different places).

## Making a backup

On the READY screen, a press opens the menu:

```
MENU

>BACK
 BACKUP 2 OF 3
 BACKUP 3 OF 5
 RESTORE KEY

PRESS: CHOOSE
```

`BACKUP 2 OF 3` (or `3 OF 5`) shows the shares one after the other; a press
moves to the next one, the last press ends with `BACKUP DONE`:

```
SHARE 1 OF 3, NEED 2
12A7 3F0C 9E41 77B2
...
8C0F 1A2B 3C

PRESS: NEXT SHARE
```

Write each share down (74 hex digits) on its own card, with the number of
the share and the key ID. Then check the cards on an offline computer:

```
$ signer-lab backup check --shares cards.txt --public-key-file device.hex
Share 1: check OK
Share 2: check OK
Share 3: check OK
Shares 1+2: the enrolled key
Shares 1+3: the enrolled key
Shares 2+3: the enrolled key
MATCHES ED25519-SHA256-61bd4534...
```

It reads one share per line (spaces are ignored), checks each share's
check digits and that every `threshold` of them give the enrolled key. It
never prints the key. Use an offline computer: it does hold the key in its
memory for a moment.

The menu opens only while the device is unlocked, and the idle lock (5
minutes) ends a backup and forgets it. So does a share the display cannot
show (BACKUP FAILED): a press never moves on to a share nobody saw. While
the menu is open the secure element answers requests with `ERR BUSY`.

## Restoring

On the new (or wiped) device, after setting its PIN: menu → `RESTORE KEY`,
then type the shares digit by digit, like the PIN (turn: 0-F, press: next
digit; the digits stay visible). After each share the device checks it:

| Shown | Meaning |
| --- | --- |
| `BAD SHARE, AGAIN` | the check digits do not match: a typing mistake |
| `OTHER BACKUP, AGAIN` | the share belongs to another backup (another tag or threshold) |
| `SAME SHARE, AGAIN` | this share was already typed |
| `WRONG SHARES, AGAIN` | the shares do not give the key they belong to (two backups of the same key mixed): start again |

When enough shares are in, it shows the start of the public key they give,
with `SAVE` and `CANCEL` (the marker starts on `CANCEL`). Compare it with
the enrolled key. `SAVE` stores the key, and the device asks to be
restarted (`KEY RESTORED`, `RESTART THE DEVICE`): the signer MCU reads the
secure element's public key only at start. Until then requests get `ERR
LOCKED`.

## The counter after a restore

Every signature carries a counter, and the host and the deployment gate
accept only counters larger than the last one they saw from that key
([key-management.md](key-management.md#approval-counter)). A new chip
starts at 0. So a restore raises the counter to at least **16 777 216**
(`SE_RESTORE_COUNTER_FLOOR`, 2^24) before it stores the key. The first
approval after a restore carries 16 777 217. If the old device had signed
more than 2^24 times, its approvals would be refused until the counter
passes the last one accepted (safe, but a nuisance).

Never use a backup on two devices at once: they would share a key and
count from the same floor. The host would still refuse a repeated
counter, so no approval is accepted twice, but one of the devices would
see its approvals refused.

## Share format

37 bytes, written as 74 hex digits in groups of four
(`firmware/se/shamir.h`, `host/signer_lab/shamir.py`):

| Bytes | Content |
| --- | --- |
| 0 | `x << 4 \| threshold`: the share's number (1-5) and how many are needed (2-5) |
| 1-32 | `y`: the polynomial at `x`, one byte per byte of the 32-byte seed |
| 33-34 | tag: the first two bytes of the device's public key |
| 35-36 | check: the first two bytes of BLAKE2b-256(`SIGNER-LAB-SHARE-V1` ‖ bytes 0-34) |

The arithmetic is in GF(2^8) with the AES polynomial, each seed byte
shared on its own: `y = seed + c1·x + … + c(k-1)·x^(k-1)` with random
`c` from the hardware RNG, new for every backup. Combining is Lagrange
interpolation at 0. Two backups of the same key have different
polynomials: their shares cannot be mixed (the tag matches, but the
result is a different key, which the device and `backup check` notice).

The check catches every single mistyped digit (a unit test tries all of
them for one share); several mistakes in one share pass it with a
probability of about 1 in 65 536, and are then caught when the result
does not match the tag.

## Tests

- Unit tests (`tests/test_shamir.py`): the field against the FIPS-197
  examples, every subset of shares for 2-of-2 to 5-of-5, one share alone
  saying nothing about the seed, every single-digit typo, mixed and
  repeated shares; the secure element's C code built for the host gives
  the same shares as the Python code and combines them; `signer-lab
  backup check`.
- Renode (`tests/signer.robot`): a 2-of-3 backup read from the display and
  checked with `backup check`, a blank key store (a new chip), shares 3
  and 1 typed on the encoder, the restored key's public key and counter
  after the restart, and an approval with it; a mistyped share refused
  and the key unchanged after the idle lock; requests refused while the
  menu is open.
- Fuzzing: `fuzz_ui` checks every share shown on the screen (check, tag,
  and that the shares give back the device seed), and that a restore saves
  only after `SAVE` was chosen on a screen that showed the key that is
  saved; `fuzz_secure_element` checks that a saved restore leaves exactly
  that seed in the key store and the counter at the floor or above, and
  that nothing else writes the key store. See [fuzzing.md](fuzzing.md).

## Limits

- The shares are shown on the display: anyone who sees the screen during
  a backup sees them. The PIN is not asked again before a backup; the
  device must be unlocked (and the idle lock limits how long).
- Typing a share takes a while (74 digits). There is no way back to a
  previous digit; a mistake is caught by the check at the end of the
  share, which then has to be typed again.
- A power cut between erasing and writing the key store loses the key
  (the next start generates a new one): restore again from the shares.
- Only the device key. The release key and the log key are files, kept
  and backed up as files (for the release key see
  [release.md](release.md)); splitting them into shares is not built.
- The secure element's code has about 500 bytes of its 32 KB left with
  the compiler CI uses (GCC 10.3; about 700 with GCC 13). A smaller 64-bit
  division than libgcc's freed some room (`firmware/runtime.c`).
  Revision B needs a bigger code area.
