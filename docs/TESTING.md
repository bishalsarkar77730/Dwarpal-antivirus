# Testing Dwarpal honestly

Two numbers matter before launch: how much real malware Dwarpal catches on its own, and how often it flags clean software. This guide measures both without guessing.

## Read this first

- **Never do the malware test on a real PC**, including your own, a family PC or a work laptop. Use a throwaway virtual machine that you revert afterwards. A single mistake (double-clicking a sample, a shared folder left on) can encrypt or steal everything the machine can reach.
- **Handle samples legally.** Download them only from research sources, only to the lab VM, and never share, upload or send them anywhere. In India, using malicious code to damage or access systems without permission is an offence under the IT Act, 2000 (sections 43 and 66), and other countries have similar laws. Follow each source's terms of use. This is not legal advice; if you're testing for a company, get written permission first.
- **Don't run the samples** for the detection test. Dwarpal is measured on files at rest, the same way it sees a download land. The optional behaviour test at the end is the only exception.
- Nothing in this repository contains or creates malware. The scripts here only scan.

## Part 1: false alarms on clean software

Run this on any PC; it is read-only.

```powershell
cargo build --release -p dwarpal
.\scripts\fp-test.ps1
```

`fp-test.ps1` creates a temporary Dwarpal home in `%TEMP%`, turns off auto-quarantine and the Defender second opinion there, and runs `dwarpal scan` (without `--quarantine`) over `C:\Windows\System32`, `C:\Program Files` and `C:\Program Files (x86)`. Nothing is moved, changed or quarantined, and your real `%LOCALAPPDATA%\Dwarpal` is never touched. The temporary home is deleted at the end.

Every detection it reports is a **likely false positive**, because those folders should be clean. It saves `likely-false-positives.csv` and `summary.csv` to a results folder it prints.

Options:

- `-Paths D:\clean-installers` scans other folders.
- `-DatabaseDir E:\Dwarpal\db` also tests a downloaded detection database (otherwise only the built-in signatures are used).
- `-Exe` picks a specific `dwarpal.exe`; `-KeepScratch` keeps the temporary home for inspection.

For "a few hundred popular programs", collect installers from their official sources into one folder and scan it:

```powershell
$ids = "Google.Chrome", "Mozilla.Firefox", "7zip.7zip", "VideoLAN.VLC", "Notepad++.Notepad++", "Git.Git", "Python.Python.3.12", "OpenJS.NodeJS.LTS", "Microsoft.VisualStudioCode", "Valve.Steam"
foreach ($id in $ids) { winget download --id $id --download-directory D:\clean-installers --accept-package-agreements --accept-source-agreements }
.\scripts\fp-test.ps1 -Paths D:\clean-installers
```

Extend the list with the top downloads in your audience (Indian banking and tax utilities, Tally, popular games and launchers, developer tools). For every hit, check the file's signature (`Get-AuthenticodeSignature`) and vendor before deciding; then fix the rule or heuristic that fired, and re-run until clean.

A good target before launch: zero malicious verdicts and a handful of suspicious ones at most across System32, Program Files and a few hundred installers.

## Part 2: real detection rate in a virtual machine

### Build the lab

1. **Hypervisor.** Hyper-V (Windows 11 Pro, Enterprise or Education) or VirtualBox. Windows 11 Home has no Hyper-V; use VirtualBox there.
2. **Guest.** A fresh Windows 11 or Windows 10 VM. Microsoft's evaluation ISOs from the Evaluation Center are free for 90 days. Give it no Microsoft account and no personal data.
3. **Isolation.** Turn off shared clipboard, drag and drop, shared folders, USB passthrough and any guest additions folder mapping. Use a NAT network only while setting up and downloading; switch to **no network** (or host-only with nothing else on it) before extracting any sample.
4. **Prepare the guest.** Install Dwarpal from the installer you are about to release (or copy `dwarpal.exe` in), download the detection database, and note its date. Turn off Windows Update so the VM stays the same across runs.
5. **Snapshot** the VM now and name it `clean`. Every test run starts from this snapshot.

### Get samples

- **MalwareBazaar** (<https://bazaar.abuse.ch>): browse by tag or signature (family names such as AgentTesla, Formbook, RedLine, Lumma, AsyncRAT, Remcos, LockBit, njRAT, XWorm) and download samples inside the VM. Each download is a zip protected with the password `infected`. The API needs a free abuse.ch Auth-Key.
- **theZoo-style research collections** on GitHub hold older, well-known samples, also in password-protected zips. Use them for coverage of classic families, and only inside the lab.
- Pick 20 to 50 samples per family across 8 to 15 families, plus a "fresh" group of samples first seen in the last 7 days. Put each family in its own folder, for example `C:\samples\AgentTesla\`. Record every SHA-256 in a list before you start.

**Avoid a circular result.** Dwarpal's hash database is built from public feeds that include MalwareBazaar. Scanning MalwareBazaar samples that were already in the database when you downloaded it mostly tests that the download worked. Report two numbers:

- all samples, and
- only samples first seen **after** the database date (this is the honest number for hashes; YARA rules and heuristics are what catch these).

### Run 1: Dwarpal alone (Defender off)

1. Revert to `clean`, then disconnect the network.
2. Turn off Microsoft Defender in the VM: Windows Security > Virus & threat protection > Manage settings > turn off **Tamper Protection**, then **Real-time protection**. Otherwise Defender deletes the samples as you extract them.
3. In `%LOCALAPPDATA%\Dwarpal\config.json` (or the Protection page), turn off the Defender second opinion and auto-quarantine, so the result is Dwarpal's own.
4. Extract the zips into their family folders (password `infected`). Don't open anything.
5. Scan, keeping the full output:

   ```powershell
   & "C:\Program Files\Dwarpal\dwarpal.exe" scan C:\samples | Tee-Object C:\results\run1.txt
   ```

6. Count detections per family:

   ```powershell
   $lines = Get-Content C:\results\run1.txt
   Get-ChildItem C:\samples -Directory | ForEach-Object {
       $family = $_.Name
       $total = (Get-ChildItem $_.FullName -File -Recurse).Count
       $mal = @($lines | Where-Object { $_ -like "*MALICIOUS*\$family\*" }).Count
       $sus = @($lines | Where-Object { $_ -like "*SUSPICIOUS*\$family\*" }).Count
       [pscustomobject]@{ Family = $family; Samples = $total; Malicious = $mal; Suspicious = $sus; Rate = if ($total) { "{0:P0}" -f ($mal / $total) } else { "n/a" } }
   } | Export-Csv C:\results\run1-by-family.csv -NoTypeInformation
   ```

   Report malicious and suspicious separately. "Suspicious" means Dwarpal would ask the user, not block.

### Run 2: Dwarpal with Defender on

This measures what a real user gets with both running, as the README recommends.

1. Revert to `clean`, disconnect the network.
2. Keep Defender's real-time protection **on**, and keep Dwarpal's Defender second opinion and auto-quarantine **on**. Make sure Dwarpal protection is running.
3. Copy the sample zips into the VM's `Downloads` folder (a watched folder) and extract them there, one family at a time.
4. Wait a minute per family, then record:
   - Dwarpal: `dwarpal quarantine list` and `dwarpal alerts -n 500`;
   - Defender: `Get-MpThreatDetection | Select-Object ThreatID, Resources, InitialDetectionTime`.
5. For each sample, note who caught it first: Dwarpal, Defender, both or neither.

### Record and revert

Use one row per sample:

| sha256 | family | first seen | in database? | run 1 result | run 1 threat name | run 2 caught by |
|---|---|---|---|---|---|---|

Then:

1. Delete `C:\samples` inside the VM.
2. Get only the result CSVs out (for example, briefly enable a one-way shared folder for `C:\results`, copy, and disable it again). Never copy samples or zips out.
3. Revert the VM to `clean`. If you are finished with the lab, delete the VM and its disks.

### Optional: behaviour test of the ransomware tripwire

Only if you are experienced with malware labs. In the same isolated, offline VM, after a fresh revert, enable a self-healing folder and the ransomware tripwire, put some dummy documents in Documents and Desktop, and run one ransomware sample. Record whether it was stopped, how many files changed before that, and whether every file was restored. Revert immediately afterwards. Never do this with the network connected.

## Publishing the numbers

Publish the detection rate per family, the date of the database, how many samples were "fresh", and the false-positive count from Part 1, along with this procedure. Honest, reproducible numbers are worth more than a high one.
