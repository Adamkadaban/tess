# tess v2

Windows-Hello-style sign-in for Linux, backed by the TPM. Type a short PIN (or your password, or
look at the camera after a PIN sign-in) at the login screen, lock screen, `sudo`, or polkit; the TPM
decides whether it is right, rate-limits guesses in hardware, and only then releases the secret that
unlocks your GNOME login keyring.

Status: work in progress. See `docs/` for the design and threat model.
