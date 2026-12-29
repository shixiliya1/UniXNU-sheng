# Local first association on sheng

This optional macOS 27.3 utility is for the original local console owner
(UID 501) of a single-user sheng installation from before the software keybag
was enabled. It has no startup job. It cannot create an account, reset a
bag, change a login password, change automatic login, remove a passcode,
or disable a system protection.

The workflow in [UniXNU PR 429](https://github.com/UniXNU/UniXNU/pull/429)
manages existing account and keybag credentials. Its empty-bag regression
test deliberately skips keybag synchronization. This separate implementation
handles initial association only, using the normal AppleKeyStoreState interface
at revision 25b0619f and the local OpenDirectory verifier.

## Preconditions

Keep an independent, restorable backup of both systems and the existing
account data. A boot image alone cannot roll back changes to Data. Do not
proceed if the owner previously had a software keybag that is now missing,
if the system has multiple users, or if account or iCloud data is in doubt.

Use the built-in tool from the owner's local graphical Terminal. Run
`/private/var/ngpu/bin/unixnu-aks-associate --status` without sudo.
Read-only status is also the default. No file and an unlocked, initialized
software keybag with no passcode are required. Any existing bag, even an
unprotected one, is outside this migration.

The owner may explicitly choose `--associate` once. The utility requires local
console ownership, an interactive terminal, an explicit confirmation and
successful verification of the current account password against the local
directory. It rechecks the owner and bag before a single first-set request.
It uses the device software keybag, not an Apple Secure Enclave. No passcode
is supplied to CI, put in arguments, written to a log, or saved by the tool.

Only an unambiguous success, an unlocked protected response, and the expected
regular file metadata count as completion. A failed write may leave a newly
initialized passwordless file. If unconfirmed, keep the session open and
check status. Do not retry, replace the file, or initialize Data.

Verify existing Keychain access, Apple Account state, fingerprint enrollment,
password unlock after restart, subsequent Touch ID unlock and wake on hardware.
The mock suite exercises the decision path. It does not test account changes,
system sign-in, persistence or fingerprint recognition on a real device.
