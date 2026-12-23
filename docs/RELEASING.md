# Releasing Dwarpal

This is the owner's checklist for building, signing and publishing a Dwarpal release, and for how people who already have Dwarpal get the update.

## How updates reach users

There is no Dwarpal server. Releases live on GitHub Releases, and the app finds them like this:

1. Once a day (and when someone presses **Check now** on the Protection page) the app asks `https://api.github.com/repos/<owner>/<repo>/releases/latest` whether a newer version exists. That request carries only a plain `User-Agent: Dwarpal-Updater` header. Nothing about the PC or the user is sent. People can turn the daily check off with **Automatically check for updates**.
2. If the release's version is newer than the running app, the tray shows "Dwarpal x.y.z is available" once for that version, and the Protection page shows **Update to x.y.z**.
3. When the user clicks it, the app downloads `DwarpalSetup-x.y.z.exe` and `SHA256SUMS.txt` from the release into `%TEMP%\DwarpalUpdate`, then:
   - checks the installer's SHA-256 against `SHA256SUMS.txt` and deletes it if they differ;
   - checks the Authenticode signature with `WinVerifyTrust`, including certificate revocation (Windows may contact the certificate authority for that). If the running `dwarpal-ui.exe` is signed, the installer must be signed by exactly the same certificate subject. If the running app is unsigned (a developer build), only the checksum is required and a warning is logged.
4. The installer is started with `--update` through the normal Windows permission prompt. It updates in place, keeps every setting, quarantined file and protected folder, and the app closes while it runs.

Two rules follow from this:

- **Every release needs both assets**: `DwarpalSetup-<version>.exe` and `SHA256SUMS.txt`, with exactly those names. The version in the file name must match the tag (tag `v0.4.0` needs `DwarpalSetup-0.4.0.exe`).
- **Keep the same certificate subject.** Once you ship a signed build, every later build must be signed by a certificate with the same subject (the full "CN=..., O=..., L=..., C=..." line). Renewals from the same CA for the same organisation normally keep it. If it ever changes, existing users can't auto-update and must download the new installer by hand, so say so in the release notes.

## 1. Point the build at your repository

The update source is compiled in. Set it before building:

```powershell
$env:DWARPAL_UPDATE_REPO = "your-github-name/dwarpal"
```

Without it the app says "This copy was built without an update source" and never contacts GitHub. The repository must be public, because the app does not log in to GitHub.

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
2. Set `DWARPAL_UPDATE_REPO` and one signing method (above).
3. Check the plan without building anything:

   ```powershell
   .\scripts\package.ps1 -WhatIf
   ```

   It prints where signtool was found, the signing mode and the exact signtool command (passwords masked).
4. Build:

   ```powershell
   .\scripts\package.ps1
   ```

   The script builds `dwarpal.exe` and `dwarpal-ui.exe`, signs both (SHA-256 file digest, RFC 3161 timestamp from `DWARPAL_TIMESTAMP_URL`, default `http://timestamp.digicert.com`), embeds them in the installer, signs `DwarpalSetup-<version>.exe`, verifies every signature, and writes `dist\SHA256SUMS.txt`. A busy timestamp server is retried twice.

   signtool is found on `PATH`, then in the newest Windows SDK under `Program Files (x86)\Windows Kits\10\bin`. Set `DWARPAL_SIGNTOOL` to use a specific one. With no signing variables set, the build is unsigned and the script prints a warning.
5. Check the result on the build PC:

   ```powershell
   Get-AuthenticodeSignature .\dist\DwarpalSetup-0.4.0.exe | Format-List Status, SignerCertificate
   Get-Content .\dist\SHA256SUMS.txt
   ```

6. Before publishing, install it in a clean virtual machine (see [TESTING.md](TESTING.md)), and test an in-place update from the previous release there.

## 4. Publish the GitHub release

With the GitHub CLI:

```powershell
git tag v0.4.0
git push origin v0.4.0
gh release create v0.4.0 dist\DwarpalSetup-0.4.0.exe dist\SHA256SUMS.txt --title "Dwarpal 0.4.0" --notes-file notes.md
```

Or on github.com: **Releases > Draft a new release**, choose the tag, upload both files, and press **Publish release**.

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
| `DWARPAL_TRUSTED_SIGNING_DLIB`, `DWARPAL_TRUSTED_SIGNING_METADATA` | Microsoft Trusted Signing |
| `DWARPAL_SIGN_THUMBPRINT` (`DWARPAL_SIGN_MACHINE_STORE=1`) | Certificate in the Windows store, USB token or cloud HSM |
| `DWARPAL_SIGN_PFX`, `DWARPAL_SIGN_PASSWORD` | PFX file (test certificates only) |
| `DWARPAL_TIMESTAMP_URL` | RFC 3161 timestamp server |
| `DWARPAL_SIGN_URL` | Optional "more information" link shown in the signature |
| `DWARPAL_SIGNTOOL` | Full path to a specific signtool.exe |
