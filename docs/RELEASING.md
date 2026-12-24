# Releasing Dwarpal

This is the owner's checklist for building, signing and publishing a Dwarpal release, and for how people who already have Dwarpal get the update.

## How updates reach users

There is no Dwarpal server. Releases live on GitHub Releases, and the app finds them like this:

1. Once a day (and when someone presses **Check now** on the Protection page) the app asks `https://api.github.com/repos/<owner>/<repo>/releases/latest` whether a newer version exists. That request carries only a plain `User-Agent: Dwarpal-Updater` header. Nothing about the PC or the user is sent. People can turn the daily check off with **Automatically check for updates**.
2. If the release's version is newer than the running app, the tray shows "Dwarpal x.y.z is available" once for that version, and the Protection page shows **Update to x.y.z**.
3. When the user clicks it, the app downloads `DwarpalSetup-x.y.z.exe.sig`, `SHA256SUMS.txt` and `DwarpalSetup-x.y.z.exe` from the release (the installer goes into `%TEMP%\DwarpalUpdate`), then:
   - checks the installer's SHA-256 against `SHA256SUMS.txt`;
   - checks the **update signature** in the `.sig` file against the public keys built into the running app. The signature covers the version, the file name, the size and the SHA-256, so an old installer can't be renamed and passed off as a new one;
   - checks the Authenticode signature with `WinVerifyTrust`, including certificate revocation (Windows may contact the certificate authority for that). If the running `dwarpal-ui.exe` is signed, the installer must be signed by exactly the same certificate subject. If the running app is unsigned (a developer build), a warning is logged and the update signature and checksum decide.

   If any check fails, the installer is deleted and the app says why. Nothing is installed.
4. The installer is started with `--update` through the normal Windows permission prompt. It updates in place, keeps every setting, quarantined file and protected folder, and the app closes while it runs.

Three rules follow from this:

- **Every release needs three assets**: `DwarpalSetup-<version>.exe`, `DwarpalSetup-<version>.exe.sig` and `SHA256SUMS.txt`, with exactly those names. The version in the file name must match the tag (tag `v0.6.2` needs `DwarpalSetup-0.6.2.exe`).
- **Never lose the update key.** Installed copies accept only updates signed with it. See the next section.
- **Keep the same certificate subject.** Once you ship a signed build, every later build must be signed by a certificate with the same subject (the full "CN=..., O=..., L=..., C=..." line). Renewals from the same CA for the same organisation normally keep it. If it ever changes, existing users can't auto-update and must download the new installer by hand, so say so in the release notes.

## Create the update key

Do this once, before the first release that has an update source.

The update key is a small secret file that only you have. Your releases are signed with it, and every copy of Dwarpal carries the matching public key. Someone who breaks into your GitHub account can upload files there, but can't sign them, so installed copies refuse the fake update.

This only works while the secret file stays off the internet. Never put it on GitHub, in a CI secret, in cloud storage or in an email.

1. Plug in a USB drive. Here it is `E:`.
2. In the project folder, run:

   ```powershell
   cargo run --release -p dwarpal-updatesign -- keygen E:\dwarpal-update.key
   ```

3. Type a passphrase twice. Nothing appears while you type. It needs at least 16 characters; five or six random words are strong and easy to type. Write it on paper and keep the paper away from the USB drive.
4. The tool prints one line of 64 letters and digits. That is the **public** key. It is not secret. Put it on its own line in `update-keys.txt` in the project folder and commit that file.
5. Copy `dwarpal-update.key` to a second USB drive and keep it in another place, such as a relative's house or a bank locker.
6. Unplug both drives. Plug one in only to sign a release.

The tool never overwrites a key file and refuses to save one inside a code repository.

`update-keys.txt` is empty until you do this. That is on purpose: with an empty file `package.ps1` refuses to build a version that has an update source, and an app built some other way refuses to install updates. Building without `DWARPAL_UPDATE_REPO` works as before.

The protection starts with the first version you ship with the key inside. Copies installed before that don't check the signature.

### If you lose the key or the passphrase

Nobody can recover either one. If every copy of the key file is gone, or the passphrase is forgotten, installed copies can never update themselves again. You would have to create a new key and ask every user to download and install the new version by hand. That is why the second backup matters.

### If someone else may have the key

They would need the file, the passphrase and your GitHub account to push a fake update. Change to a new key straight away: put only the new public key in `update-keys.txt` and publish that release at once, signed with the old key (or with the spare, if installed copies already carry one).

### Changing to a new key

`update-keys.txt` can hold two keys, one per line. A copy of Dwarpal accepts an update signed by any key that was in the file when that copy was built.

1. Create the new key with `keygen` under a new file name, and back it up twice.
2. Add its public key as a second line in `update-keys.txt`, below the old one.
3. Publish a release signed with the **old** key. Everyone who installs it now accepts both keys.
4. Wait until most people have updated, for example two or three months.
5. Remove the old line, and sign with the **new** key from then on. People who skipped every release since step 3 have to install by hand once.

It is a good idea to do steps 1 to 3 early and keep the second key as a spare. If the first key is lost, you can then switch to the spare without anyone reinstalling.

### What it does not protect

The signature is checked by the app when it updates itself. Someone who downloads the installer from GitHub by hand doesn't get this check; a code-signing certificate (below) is what helps them. It also can't stop an attacker from deleting your releases, so that people see no update at all.

## 1. Point the build at your repository

The update source is compiled in. Set it before building:

```powershell
$env:DWARPAL_UPDATE_REPO = "your-github-name/dwarpal"
```

You also need a public key in `update-keys.txt` (see [Create the update key](#create-the-update-key)); without one `package.ps1` stops.

Without `DWARPAL_UPDATE_REPO` the app says "This copy was built without an update source" and never contacts GitHub. The repository must be public, because the app does not log in to GitHub.

## 2. Get a code-signing certificate

Unsigned, Windows SmartScreen shows "Windows protected your PC", and other antivirus products are much more likely to flag a program that edits the hosts file and the firewall. Sign every release that leaves your PC.

Since June 2023 every publicly trusted code-signing certificate, OV or EV, must keep its private key on hardware (a USB token or a cloud HSM). You will not get a plain `.pfx` file from a CA any more. That decides which signing mode in `package.ps1` you use.

### Option A: Microsoft Trusted Signing (Azure)

The cheapest route where it is available (the Basic tier is around USD 10 a month, and the certificate is renewed for you every few days, so there is nothing to expire).

- Check eligibility first. Microsoft has opened public-trust signing to organisations and individuals only in some countries, and the list changes. If your Indian organisation or you as an individual can't validate, use Option B.
- In the Azure portal, create a Trusted Signing account, complete identity validation, and create a **Public Trust** certificate profile.
- Give your Azure identity the "Trusted Signing Certificate Profile Signer" role on the account.
- Install the dlib: the `Microsoft.Trusted.Signing.Client` NuGet package contains `bin\x64\Azure.CodeSigning.Dlib.dll`.
- Write `metadata.json`:

  ```json
  {
    "Endpoint": "https://eus.codesigning.azure.net",
    "CodeSigningAccountName": "your-account",
    "CertificateProfileName": "your-profile"
  }
  ```

  Use the endpoint of the region you created the account in.
- Sign in so the dlib can get a token: `az login`, or set `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and `AZURE_CLIENT_SECRET` for a service principal.
- Then:

  ```powershell
  $env:DWARPAL_TRUSTED_SIGNING_DLIB = "C:\tools\TrustedSigning\bin\x64\Azure.CodeSigning.Dlib.dll"
  $env:DWARPAL_TRUSTED_SIGNING_METADATA = "C:\tools\TrustedSigning\metadata.json"
  ```

  In this mode `package.ps1` timestamps with `http://timestamp.acs.microsoft.com` unless you set `DWARPAL_TIMESTAMP_URL`. Trusted Signing needs a recent signtool (Windows SDK 10.0.22621 or later).

### Option B: an OV or EV certificate from a CA that sells in India

- **eMudhra (emSign)** and **Capricorn CA** are Indian certificate authorities that sell code-signing certificates and ship them on a USB token. Resellers of **Sectigo**, **DigiCert** and **GlobalSign** also sell in India, often for less.
- **OV** (organisation validated) is enough. Expect to provide company registration (certificate of incorporation, GST or Udyam registration), a verifiable business phone number and an identity check of the person ordering. Some CAs also issue OV certificates to individual developers after an Aadhaar or passport check.
- **EV** costs more. Microsoft no longer gives EV-signed files instant SmartScreen reputation, so EV is mainly worth it if a customer demands it.
- Signing with a USB token: install the CA's token driver, plug the token in, and the certificate appears in your personal certificate store. Find its thumbprint with:

  ```powershell
  Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Format-List Subject, Thumbprint, NotAfter
  ```

  Then:

  ```powershell
  $env:DWARPAL_SIGN_THUMBPRINT = "0123456789ABCDEF0123456789ABCDEF01234567"
  ```

  The token asks for its PIN while signing. If the certificate is in the machine store instead, also set `DWARPAL_SIGN_MACHINE_STORE=1`.
- Cloud HSM products from these CAs (eSigner, KeyLocker and similar) install a key storage provider that also makes the certificate show up in the store, so the thumbprint mode works for them too. Follow the CA's setup guide.

### PFX mode (testing only)

`DWARPAL_SIGN_PFX` and `DWARPAL_SIGN_PASSWORD` sign with a `.pfx` file. Publicly trusted CAs no longer issue these, so this is for a self-signed test certificate in a lab, or an internal company CA. A self-signed certificate only verifies on PCs where you have installed it as trusted; `package.ps1` refuses to finish if the signature does not verify on the build PC. The password is passed to signtool on its command line, so use this only on a machine you control.

## 3. Build and sign

1. Bump the version to the same value in `Cargo.toml`, `ui\Cargo.toml` and `installer\Cargo.toml`, and add an entry to `CHANGELOG.md`. `package.ps1` stops if the three versions differ.
2. Set `DWARPAL_UPDATE_REPO` and one signing method (above). Plug in the USB drive with the update key and set:

   ```powershell
   $env:DWARPAL_UPDATE_KEY = "E:\dwarpal-update.key"
   ```

   This is only the path. The passphrase is always typed, never stored in a variable.
3. Check the plan without building anything:

   ```powershell
   .\scripts\package.ps1 -WhatIf
   ```

   It prints where signtool was found, the signing mode, the exact signtool command (passwords masked), the update key and the files it will create.
4. Build:

   ```powershell
   .\scripts\package.ps1
   ```

   The script builds `dwarpal.exe` and `dwarpal-ui.exe`, signs both (SHA-256 file digest, RFC 3161 timestamp from `DWARPAL_TIMESTAMP_URL`, default `http://timestamp.digicert.com`), embeds them in the installer, signs `DwarpalSetup-<version>.exe`, verifies every signature, and writes `dist\SHA256SUMS.txt`. Last, it asks for the update key's passphrase, writes `dist\DwarpalSetup-<version>.exe.sig`, and checks it against `update-keys.txt`. Unplug the USB drive afterwards. A busy timestamp server is retried twice.

   signtool is found on `PATH`, then in the newest Windows SDK under `Program Files (x86)\Windows Kits\10\bin`. Set `DWARPAL_SIGNTOOL` to use a specific one. With no signing variables set, the build is unsigned and the script prints a warning.
5. Check the result on the build PC:

   ```powershell
   Get-AuthenticodeSignature .\dist\DwarpalSetup-0.6.2.exe | Format-List Status, SignerCertificate
   Get-Content .\dist\SHA256SUMS.txt
   cargo run --release -p dwarpal-updatesign -- verify .\dist\DwarpalSetup-0.6.2.exe
   ```

   You can also build without the USB drive and sign later, for example on another PC. Leave `DWARPAL_UPDATE_KEY` unset, then run this on the finished installer:

   ```powershell
   cargo run --release -p dwarpal-updatesign -- sign .\dist\DwarpalSetup-0.6.2.exe --key E:\dwarpal-update.key
   ```

   Sign after everything else. Any later change to the installer, including code signing, makes the `.sig` wrong.

6. Before publishing, install it in a clean virtual machine (see [TESTING.md](TESTING.md)), and test an in-place update from the previous release there.

## 4. Publish the GitHub release

With the GitHub CLI:

```powershell
git tag v0.6.2
git push origin v0.6.2
gh release create v0.6.2 dist\DwarpalSetup-0.6.2.exe dist\DwarpalSetup-0.6.2.exe.sig dist\SHA256SUMS.txt --title "Dwarpal 0.6.2" --notes-file notes.md
```

Or on github.com: **Releases > Draft a new release**, choose the tag, upload all three files, and press **Publish release**.

If you forgot the `.sig`, add it with `gh release upload v0.6.2 dist\DwarpalSetup-0.6.2.exe.sig`. Until it is there, installed copies refuse the update.

The installers that GitHub Actions builds for a tag are **not** signed with the update key, because the key must never be on GitHub. Don't publish those; publish the ones you built and signed on your own PC.

- Don't mark it as a pre-release and don't leave it as a draft. The app only looks at the latest full release.
- Don't edit or replace the assets after publishing. If something is wrong, publish a new version with a higher number; people may already have downloaded the old file and the checksum must stay true.
- Within a day every installed copy with automatic checks on sees the update; anyone can press **Check now** to see it at once. GitHub allows 60 unauthenticated API requests per hour per IP address, which is far more than one check a day needs.

## 5. SmartScreen reputation and false positives

Signing proves who made the file; it doesn't make SmartScreen trust it on day one. Reputation is built per certificate and per file as people download and run it without trouble, so the first releases on a new certificate may still show a warning for a while. Keep using the same certificate, and avoid rebuilding a release once it's out.

Because Dwarpal edits the hosts file, firewall rules and DNS settings, antivirus engines may flag it. After each release:

1. Upload `DwarpalSetup-<version>.exe` to VirusTotal and note any detections.
2. Submit the installer and both programs to Microsoft at <https://www.microsoft.com/en-us/wdsi/filesubmission>. Sign in, choose **Software developer**, pick Microsoft Defender Antivirus or SmartScreen as appropriate, select **Incorrectly detected as malware/malicious** (or ask for a reputation review if SmartScreen blocks it), and explain what Dwarpal is. Signed files are reviewed faster.
3. Report any other engine's detection through that vendor's false-positive form, linking the GitHub release.

## Quick reference

| Variable | Used for |
|---|---|
| `DWARPAL_UPDATE_REPO` | `owner/repo` the app checks for updates (compiled in) |
| `DWARPAL_UPDATE_KEY` | Path of the private update key file, on the USB drive |
| `DWARPAL_TRUSTED_SIGNING_DLIB`, `DWARPAL_TRUSTED_SIGNING_METADATA` | Microsoft Trusted Signing |
| `DWARPAL_SIGN_THUMBPRINT` (`DWARPAL_SIGN_MACHINE_STORE=1`) | Certificate in the Windows store, USB token or cloud HSM |
| `DWARPAL_SIGN_PFX`, `DWARPAL_SIGN_PASSWORD` | PFX file (test certificates only) |
| `DWARPAL_TIMESTAMP_URL` | RFC 3161 timestamp server |
| `DWARPAL_SIGN_URL` | Optional "more information" link shown in the signature |
| `DWARPAL_SIGNTOOL` | Full path to a specific signtool.exe |
