# Security policy

Dwarpal runs with high privileges and people rely on it, so please report security holes privately and give us time to fix them before you publish details.

## Report a vulnerability

Use GitHub's private form: **[Report a vulnerability](https://github.com/bishalsarkar77730/Dwarpal-antivirus/security/advisories/new)**. Only the maintainers can see it. You need a free GitHub account.

Please don't open a public issue, discussion or pull request for it.

Include what you can:

- the Dwarpal version (`dwarpal --version`) and your Windows version;
- what an attacker needs first, and what they gain;
- steps or a small proof of concept that shows the problem;
- a fix, if you have an idea for one.

Don't attach live malware. Describe it and give its SHA-256.

## What happens next

1. We aim to reply within 7 days. This is a small volunteer project, so it can sometimes take longer.
2. We confirm the problem, agree on a date to publish, and keep you posted.
3. We release a fix and publish an advisory that credits you, unless you'd rather stay anonymous.

There is no paid bug bounty.

## Supported versions

Only the [latest release](https://github.com/bishalsarkar77730/Dwarpal-antivirus/releases/latest) gets security fixes.

## What counts

Report these privately:

- an ordinary program gaining administrator or SYSTEM rights through Dwarpal;
- escaping the scan sandbox, or running code by getting Dwarpal to scan a file;
- making Dwarpal delete, overwrite or restore files it shouldn't, for example with links or junctions;
- installing a fake update, or getting around the update signature;
- turning protection off, or changing protected settings, without administrator rights;
- getting around the settings lock in a way the README doesn't already list;
- Dwarpal leaking anything about the user, their files or their PC.

These are normal bugs, so open a [public issue](https://github.com/bishalsarkar77730/Dwarpal-antivirus/issues):

- malware that Dwarpal doesn't detect, or a harmless file it flags;
- anything under [Limitations](README.md#limitations) in the README;
- an attack that already needs administrator rights.

## Testing rules

Test only on PCs you own, ideally in a virtual machine. Don't access other people's data and don't disrupt services that Dwarpal downloads from. If you follow this policy in good faith, we'll treat your research as welcome.
