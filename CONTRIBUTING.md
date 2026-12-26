# Contributing to Dwarpal

Thanks for helping. Dwarpal is a free, open-source antivirus for Windows, and it gets better when security people, Rust developers and everyday users look at it closely.

**Found a security hole in Dwarpal itself?** Don't open an issue. Report it privately as described in [SECURITY.md](SECURITY.md).

## Ways to help

- **Report a false alarm.** Click **Report false alarm** next to the file in Quarantine, check the text and post it as an issue, with where the file comes from. Don't attach the file.
- **Report something Dwarpal missed.** Describe what it does and give its SHA-256. Never upload malware to this repository, in an issue, a pull request or a test.
- **Pick an issue.** Ones labelled [good first issue](https://github.com/bishalsarkar77730/Dwarpal-antivirus/labels/good%20first%20issue) are small and say which files to look at. Leave a comment so two people don't do the same work.
- **Review the design.** The scan sandbox, the Windows service, the update signature and the run guard are the parts where a second pair of eyes helps most.

For a big change, open an issue first so we can agree on the approach before you spend time on it.

## Set up

You need Windows 10 or 11, the stable [Rust toolchain](https://rustup.rs) and the Visual Studio Build Tools with the "Desktop development with C++" workload.

```powershell
git clone https://github.com/bishalsarkar77730/Dwarpal-antivirus.git
cd Dwarpal-antivirus
cargo build --workspace
```

**If Dwarpal 0.6.2 or older is installed on your PC,** its clone check flags some of its own source files, because code that guards passwords mentions the same folders as code that steals them. They are moved to quarantine and the build fails with "file not found for module". Install a newer version, or restore them on the Quarantine page and tick **Trust this file**.

To build the installer, add the 32-bit target once and run the packaging script:

```powershell
rustup target add i686-pc-windows-msvc
.\scripts\package.ps1
```

The [project layout](README.md#project-layout) in the README shows what lives where.

## Try your change safely

Dwarpal changes system settings, so keep your experiments away from the real ones:

- Point it at a throwaway folder: `cargo run -- --home C:\temp\dwarpal-test status`. The app reads the same folder from the `DWARPAL_HOME` environment variable.
- Test anything that touches the firewall, DNS, hosts file, services or Windows protections in a virtual machine.
- Never run real malware outside an isolated virtual machine. [docs/TESTING.md](docs/TESTING.md) explains how to set one up.

## Before you open a pull request

These three must pass. GitHub runs them again on your pull request.

```powershell
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The engine also has to compile on Linux and macOS, so put Windows-only code behind `#[cfg(windows)]`.

A good pull request:

- does one thing, and says what changed and why;
- has a test that fails without the change;
- for a new or changed detection rule, has tests for both sides: something bad that is caught, and similar harmless code that is left alone;
- adds a line to [CHANGELOG.md](CHANGELOG.md) if users will notice it.

## House rules

- **Privacy comes first.** Dwarpal has no server, no account and no telemetry. Changes that send anything about the user, their files or their PC won't be merged.
- **Stay light.** No kernel driver, nothing that touches games or anti-cheat, and heavy work waits while someone plays.
- **False alarms hurt.** When a rule isn't sure, warn. Quarantine only when it is.
- **No comments in the code.** Use clear names and small functions. Command-line help goes in `clap` attributes.
- **No attack strings in plain text.** Build test samples at runtime or use the `hide!` macro in `src/protection/behavior/cmdline.rs`, so the source and the programs don't set off virus scanners.
- **No secrets, not even fake ones.** Build test tokens at runtime.
- **Native look.** The app follows Windows Settings. Plain words, no decoration.

## Commit messages

Say what the commit does, in the present tense, in about 70 characters:

```
Check requirements.txt folders before Python runs
Stop flagging ASUS setup scripts as threats
```

Add a blank line and a few more words if the reason isn't obvious. Avoid messages like "update" or "fix".

## License

By contributing, you agree that your work is released under the [MIT License](LICENSE).
