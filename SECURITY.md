# Security policy

The Collector logs in to network devices with the operator's credentials, so
a flaw in it matters. We want to hear about one.

## Reporting a vulnerability

Email **info@woohoo-solutions.com** with "Collector security" in the subject.
Please do not open a public issue, pull request or discussion for it.

To encrypt the report, use our GPG key, fingerprint
`111B 1886 A5B8 AD1A 5C94 972D C2D0 B57E 5D97 A563`, published on the
Security page of woohoo-solutions.com. Compare the fingerprint there before
you use it.

Include what you can of: the version (`disconet-collector --version`), the platform
and OS the Collector ran against, what you did, what happened, and what you
expected. Never send a real device's configuration, output or credentials;
a made-up reproduction is enough.

We confirm receipt within 5 working days, keep you told of progress, and
credit you in the release notes unless you ask us not to. We ask that you
give us 90 days to release a fix before you publish.

## Scope

The Collector is run by its operator against the operator's own network, and
it uses the access that network already has in place. By default it logs in
over SSH, over SSH with the legacy algorithms an old device is limited to,
to a device whose RSA host key is shorter than current clients accept, and
over Telnet wherever no SSH route got as far as asking for a credential and
TCP/23 answers (a device with no SSH, SSH that could not be negotiated, an
SSH connection closed before the key exchange); it pins a new SSH host key
on first use without asking. It records, per device, which of these was
used. This is the documented behaviour (`README.md`, "How devices are
reached"; `docs/SECURITY-POSTURE.md`), not a vulnerability, and a report that
the Collector "supports Telnet" or "accepts weak algorithms" describes the
network it was pointed at.

## What counts as a vulnerability

Anything that breaks what the documents say the Collector does:

- a command sent to a device that is not in `netstate/commands.yaml` or in
  the fixed session setup the README lists;
- any path into configuration mode;
- a changed SSH host key accepted;
- a host key pinned without the engineer's `y` when `--strict-host-keys` was
  given, or a key pinned on first use that `known_hosts` and the manifest do
  not record as accepted on first use;
- a login sent over Telnet when `--no-telnet` was given, or after an SSH
  login to the same device had already asked for a password, been refused or
  met a refused host key;
- legacy SSH algorithms offered when `--no-legacy-ssh` was given, other than
  through the Collector's own client to a device with an RSA host key under
  1024 bits;
- a way in that was used and is missing from, or wrong in, the manifest's
  access record;
- logins that continue with a credential after two devices in a row refused
  it, or a refused login repeated within one run;
- a secret written to disk unredacted, beyond the limits the README states;
- anything in an export archive or a support bundle besides what the
  documents list, or a tampered archive that `disconet-collector verify`
  passes;
- anything the Collector sends anywhere other than to the devices and jump
  hosts in the testbed;
- an offline bundle that does not match its `SHA256SUMS`, or that verifies
  under a key other than the one above;
- anything `docs/SECURITY-POSTURE.md` states that the software does not do.

## Supported versions

Only the latest release gets fixes.
