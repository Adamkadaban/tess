# Security

tess decides who may sign in, so reports are very welcome.

## Reporting a vulnerability

Please do not open a public issue. Use **Report a vulnerability** on the Security tab of the repository, or
write to adamkadaban@gmail.com. Say what an attacker needs, what they get, and how to reproduce it. You should
get an answer within a week.

Please test on a spare machine or a virtual machine with a virtual TPM. Wrong PINs count toward the lockout of
the real TPM, which Windows and disk encryption may share.

## Supported versions

Only the latest release gets fixes.

## What counts

`docs/threat-model.md` lists what tess protects and what it does not. Particularly interesting:

- signing in, unlocking the screen, or getting the login password without the PIN, the password, or the face
- guessing PINs faster than the TPM allows, or using up someone's attempts from another account
- one user reading or changing what belongs to another
- face accepting something that `docs/face-evaluation.md` says it refuses

Already known: face can be fooled by a prepared attacker with a photo of you, and root can do more than tess can
prevent. The runtime guard is experimental, and new ways around it are worth reporting.
