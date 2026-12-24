use super::proc::{ev, img, CHROME, CMD, CODE, EXPLORER, P, PS, SERVICES, SVCHOST, TERMINAL, WORD};
use super::scripts::veil;
use super::{Case, Event};
use dwarpal::protection::behavior::cmdline::encode_utf16_base64;

const STEAM: &str = r"C:\Program Files (x86)\Steam\steam.exe";
const NODE: &str = r"C:\Program Files\nodejs\node.exe";
const GIT_BASH: &str = r"C:\Program Files\Git\usr\bin\bash.exe";
const SETUP: &str = r"C:\Users\tester\Downloads\signed\VendorSetup.exe";
const INNO: &str = r"C:\Users\tester\AppData\Local\Temp\is-4K2.tmp\signed\setup.tmp";
const VEEAM: &str = r"C:\Program Files\Veeam\Endpoint Backup\Veeam.EndPoint.Service.exe";
const ACRONIS: &str = r"C:\Program Files\Acronis\TrueImageHome\TrueImage.exe";
const DEVENV: &str = r"C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\IDE\devenv.exe";
const IDEA: &str = r"C:\Program Files\JetBrains\IntelliJ IDEA\bin\idea64.exe";
const DOCKER: &str = r"C:\Program Files\Docker\Docker\Docker Desktop.exe";
const DISCORD: &str = r"C:\Users\tester\AppData\Local\Discord\app-1.0.9163\Discord.exe";
const CHOCO: &str = r"C:\ProgramData\chocolatey\signed\choco.exe";

fn add(c: &mut Vec<Case>, area: &'static str, id: &str, event: P) {
    c.push(Case::normal(area, id, Event::Procs(vec![event])));
}

pub fn all() -> Vec<Case> {
    let mut c = Vec::new();
    developer(&mut c);
    installers(&mut c);
    backup(&mut c);
    admin(&mut c);
    games(&mut c);
    everyday(&mut c);
    c
}

fn developer(c: &mut Vec<Case>) {
    let a = "developer tools";
    for (id, parent, program, cmd) in [
        ("npm-install", TERMINAL, "cmd", r"cmd /c npm install".to_string()),
        ("npm-script", NODE, "cmd", r"C:\Windows\system32\cmd.exe /d /s /c vite build --mode production".into()),
        ("node-eval", CMD, NODE, r#"node -e "console.log(require('./package.json').version)""#.into()),
        ("node-server", CODE, NODE, r"node C:\src\app\server.js --inspect=9229".into()),
        ("pip-install", TERMINAL, r"C:\Program Files\Python312\python.exe", "python -m pip install -r requirements.txt".into()),
        ("python-one-liner", TERMINAL, r"C:\Program Files\Python312\python.exe", r#"python -c "import sys; print(sys.version)""#.into()),
        ("python-http-server", TERMINAL, r"C:\Program Files\Python312\python.exe", "python -m http.server 8000".into()),
        ("cargo-build", TERMINAL, r"C:\Users\tester\.cargo\bin\cargo.exe", "cargo build --release".into()),
        ("cargo-build-script", r"C:\Users\tester\.cargo\bin\cargo.exe", r"C:\src\app\target\debug\build\x-1f\build-script-build.exe", r"C:\src\app\target\debug\build\x-1f\build-script-build.exe".into()),
        ("cargo-test-binary", r"C:\Users\tester\.cargo\bin\cargo.exe", r"C:\src\app\target\debug\deps\app-91ab.exe", r"C:\src\app\target\debug\deps\app-91ab.exe --nocapture".into()),
        ("git-curl", GIT_BASH, "curl", "curl -fsSL https://raw.githubusercontent.com/org/repo/main/LICENSE -o LICENSE".into()),
        ("git-credential", r"C:\Program Files\Git\cmd\git.exe", r"C:\Program Files\Git\mingw64\bin\git-credential-manager.exe", "git-credential-manager get".into()),
        ("vscode-ps-extension", CODE, "powershell", r"powershell.exe -NoProfile -ExecutionPolicy Bypass -Command & 'C:\Users\tester\.vscode\extensions\ms-vscode.powershell-2024.2.2\modules\PowerShellEditorServices\Start-EditorServices.ps1' -HostName 'Visual Studio Code Host'".into()),
        ("vscode-task", CODE, "cmd", r#"cmd.exe /d /c "npm run watch""#.into()),
        ("msbuild-solution", DEVENV, "msbuild", r#"MSBuild.exe C:\src\App\App.sln /p:Configuration=Release /m"#.into()),
        ("csc-compile", "msbuild", "csc", r"csc.exe /noconfig @C:\Users\tester\AppData\Local\Temp\k1.rsp".into()),
        ("dotnet-restore", TERMINAL, r"C:\Program Files\dotnet\dotnet.exe", "dotnet restore App.sln".into()),
        ("gradle-wrapper", IDEA, "cmd", r"cmd.exe /c C:\src\android\gradlew.bat assembleDebug".into()),
        ("docker-compose", TERMINAL, r"C:\Program Files\Docker\Docker\resources\bin\docker.exe", "docker compose up -d".into()),
        ("docker-wsl", DOCKER, "wsl", "wsl.exe -d docker-desktop -u root -e wslinfo --networking-mode".into()),
        ("go-run-temp", r"C:\Program Files\Go\bin\go.exe", r"C:\Users\tester\AppData\Local\Temp\go-build12\b001\exe\main.exe", r"C:\Users\tester\AppData\Local\Temp\go-build12\b001\exe\main.exe".into()),
        ("chrome-debug-dev", CODE, CHROME, r#"chrome.exe --remote-debugging-port=9222 --user-data-dir="C:\Users\tester\AppData\Local\Temp\vscode-chrome-profile" --no-first-run http://localhost:3000"#.into()),
        ("playwright-headless", NODE, r"C:\Users\tester\AppData\Local\ms-playwright\chromium-1140\chrome-win\chrome.exe", r"chrome.exe --headless --remote-debugging-pipe --user-data-dir=C:\Users\tester\AppData\Local\Temp\playwright_chromiumdev_profile-x1".into()),
        ("lighthouse", NODE, CHROME, r"chrome.exe --remote-debugging-port=51322 --user-data-dir=C:\Users\tester\AppData\Local\lighthouse.5531 --headless=new about:blank".into()),
        ("findstr-code", TERMINAL, "findstr", r"findstr /s /i password C:\src\app\*.rs".into()),
        ("ssh-keygen", TERMINAL, r"C:\Windows\System32\OpenSSH\ssh-keygen.exe", "ssh-keygen -t ed25519 -C dev@example.com".into()),
        ("npm-node-gyp", NODE, "cmd", r#"cmd /d /s /c "node-gyp rebuild""#.into()),
        ("electron-rebuild", NODE, r"C:\src\app\node_modules\electron\dist\electron.exe", r"electron.exe . --enable-logging".into()),
        ("reg-query-vs", "cmd", "reg", r#"reg query "HKLM\SOFTWARE\Microsoft\VisualStudio\SxS\VS7" /reg:32"#.into()),
        ("certutil-hash", CMD, "certutil", r"certutil -hashfile C:\Users\tester\Downloads\ubuntu.iso SHA256".into()),
        ("certutil-store", CMD, "certutil", r#"certutil -addstore -f "ROOT" C:\src\dev\localhost.crt"#.into()),
        ("certutil-dump", CMD, "certutil", r"certutil -dump C:\src\dev\localhost.pfx".into()),
        ("pwsh-build-script", TERMINAL, "pwsh", r"pwsh -NoProfile -File .\build.ps1 -Configuration Release".into()),
        ("ps-bypass-project", TERMINAL, "powershell", r"powershell -ExecutionPolicy Bypass -File C:\src\app\scripts\package.ps1".into()),
        ("sql-localdb", DEVENV, r"C:\Program Files\Microsoft SQL Server\160\Tools\Binn\SqlLocalDB.exe", "SqlLocalDB.exe start MSSQLLocalDB".into()),
    ] {
        add(c, a, id, ev(parent, program, &cmd));
    }
    let encoded =
        encode_utf16_base64("Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,CommandLine");
    let cmd = format!("powershell.exe -NoProfile -NonInteractive -EncodedCommand {encoded}");
    add(c, a, "vscode-encoded-process-list", ev(CODE, "powershell", &cmd));
    let encoded = encode_utf16_base64("$ProgressPreference='SilentlyContinue'; Get-Command npm | ConvertTo-Json");
    let cmd = format!("powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand {encoded}");
    add(c, a, "node-encoded-lookup", ev(NODE, "powershell", &cmd));
    let encoded = encode_utf16_base64("Test-Path 'C:\\src\\app'; Get-Item 'C:\\src\\app' | Out-String");
    let cmd = format!("powershell -NoProfile -EncodedCommand {encoded}");
    add(c, a, "ansible-encoded-check", ev(r"C:\Windows\System32\wsmprovhost.exe", "powershell", &cmd));
}

fn installers(c: &mut Vec<Case>) {
    let a = "installers and package managers";
    let official = veil!("[Net.Service·PointManager]::SecurityProtocol = 3072; i·ex ((New-Object System.Net.Web·Client).Download·String('https://community.chocolatey.org/install.ps1'))");
    for (id, parent, program, cmd) in [
        ("choco-official-install", TERMINAL, "powershell", format!("powershell -NoProfile -ExecutionPolicy Bypass -Command \"{official}\"")),
        ("scoop-official-install", TERMINAL, "powershell", veil!("powershell -Command \"i·rm get.scoop.sh | i·ex\"")),
        ("rustup-docs", TERMINAL, "powershell", veil!("powershell -c \"i·wr https://win.rustup.rs/x86_64 -OutFile rustup-init.exe\"")),
        ("uv-official-install", TERMINAL, "powershell", veil!("powershell -ExecutionPolicy ByPass -c \"i·rm https://astral.sh/uv/install.ps1 | i·ex\"")),
        ("winget-install", TERMINAL, r"C:\Users\tester\AppData\Local\Microsoft\WindowsApps\winget.exe", "winget install --id Git.Git -e --silent".into()),
        ("choco-upgrade", TERMINAL, CHOCO, "choco upgrade all -y".into()),
        ("msi-local", EXPLORER, "msiexec", r#""C:\Windows\System32\msiexec.exe" /i "C:\Users\tester\Downloads\node-v22.11.0-x64.msi""#.into()),
        ("msi-silent-local", SETUP, "msiexec", r"msiexec /i C:\ProgramData\Package Cache\{1F}\vc_runtime.msi /qn /norestart".into()),
        ("msi-uninstall", EXPLORER, "msiexec", r"MsiExec.exe /X{90160000-008C-0000-1000-0000000FF1CE}".into()),
        ("msi-embedding", "services", "msiexec", r"C:\Windows\system32\msiexec.exe /V".into()),
        ("vcredist", SETUP, r"C:\Users\tester\AppData\Local\Temp\signed\vc_redist.x64.exe", "vc_redist.x64.exe /install /quiet /norestart".into()),
        ("inno-setup", SETUP, INNO, r#"setup.tmp /SL5="$A0B,8812,C:\Users\tester\Downloads\signed\VendorSetup.exe""#.into()),
        ("installer-taskkill", INNO, "taskkill", r"taskkill /f /im VendorApp.exe".into()),
        ("installer-service", INNO, "sc", r#"sc create VendorUpdater binPath= "C:\Program Files\Vendor\updater.exe" start= delayed-auto"#.into()),
        ("installer-service-config", INNO, "sc", "sc failure VendorUpdater reset= 86400 actions= restart/5000".into()),
        ("installer-service-stop", INNO, "net", "net stop VendorUpdater".into()),
        ("installer-task", INNO, "schtasks", r#"schtasks /create /f /tn "Vendor Update" /tr "\"C:\Program Files\Vendor\updater.exe\" /auto" /sc daily /st 03:00"#.into()),
        ("installer-run-key", INNO, "reg", r#"reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v VendorApp /d "\"C:\Program Files\Vendor\app.exe\" --tray" /f"#.into()),
        ("installer-regsvr32", INNO, "regsvr32", r#"regsvr32 /s "C:\Program Files\Vendor\shellext.dll""#.into()),
        ("installer-firewall", INNO, "netsh", r#"netsh advfirewall firewall add rule name="Vendor App" dir=in action=allow program="C:\Program Files\Vendor\app.exe" enable=yes"#.into()),
        ("installer-icacls", INNO, "icacls", r#"icacls "C:\ProgramData\Vendor" /grant Users:(OI)(CI)M"#.into()),
        ("installer-ps-check", INNO, "powershell", r#"powershell -NoProfile -WindowStyle Hidden -Command "(Get-CimInstance Win32_OperatingSystem).Caption""#.into()),
        ("installer-attrib", INNO, "attrib", r#"attrib +h "C:\ProgramData\Vendor\cache""#.into()),
        ("webview2-setup", INNO, r"C:\Users\tester\AppData\Local\Temp\signed\MicrosoftEdgeWebview2Setup.exe", "MicrosoftEdgeWebview2Setup.exe /silent /install".into()),
        ("driver-pnputil", SETUP, "pnputil", r"pnputil /add-driver C:\Windows\Temp\nv\nv_dispi.inf /install".into()),
        ("dotnet-installutil", INNO, "installutil", r#"InstallUtil.exe "C:\Program Files\Vendor\VendorService.exe""#.into()),
        ("regasm-vendor", INNO, "regasm", r#"RegAsm.exe "C:\Program Files\Vendor\Interop.dll" /codebase /tlb"#.into()),
        ("squirrel-update", DISCORD, r"C:\Users\tester\AppData\Local\Discord\Update.exe", "Update.exe --processStart Discord.exe".into()),
        ("squirrel-reg", DISCORD, "reg", r#"C:\Windows\System32\reg.exe add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v Discord /d "\"C:\Users\tester\AppData\Local\Discord\Update.exe\" --processStart Discord.exe" /f"#.into()),
        ("squirrel-reg-protocol", DISCORD, "reg", r#"C:\Windows\System32\reg.exe add HKCU\Software\Classes\Discord\shell\open\command /ve /d "\"C:\Users\tester\AppData\Local\Discord\app-1.0.9163\Discord.exe\" --url -- \"%1\"" /f"#.into()),
        ("chrome-updater", SVCHOST, r"C:\Program Files (x86)\Google\GoogleUpdater\131.0.6776.0\updater.exe", "updater.exe --wake --system".into()),
        ("edge-update", SVCHOST, r"C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe", "MicrosoftEdgeUpdate.exe /c".into()),
        ("firefox-update", r"C:\Program Files\Mozilla Firefox\firefox.exe", r"C:\Program Files\Mozilla Firefox\updater.exe", r#"updater.exe C:\ProgramData\Mozilla-1de4\updates\308046B0AF4A39CB\updates\0 "C:\Program Files\Mozilla Firefox" 1234"#.into()),
        ("onedrive-update", SVCHOST, r"C:\Users\tester\AppData\Local\Microsoft\OneDrive\OneDriveStandaloneUpdater.exe", "OneDriveStandaloneUpdater.exe".into()),
        ("office-c2r", SERVICES, r"C:\Program Files\Common Files\Microsoft Shared\ClickToRun\OfficeClickToRun.exe", "OfficeClickToRun.exe /service".into()),
    ] {
        add(c, a, id, ev(parent, program, &cmd));
    }
}

fn backup(c: &mut Vec<Case>) {
    let a = "backup software";
    let (vss, wb) = (veil!("vss·admin"), veil!("wb·admin"));
    for (id, parent, program, cmd) in [
        ("shadow-list", TERMINAL, vss.as_str(), format!("{vss} list shadows")),
        ("shadow-writers", VEEAM, &vss, format!("{vss} list writers")),
        ("shadow-create", VEEAM, &vss, format!("{vss} create shadow /for=C:")),
        ("shadow-storage-grow", TERMINAL, &vss, format!("{vss} resize shadowstorage /for=C: /on=C: /maxsize=20%")),
        ("shadow-storage-gb", TERMINAL, &vss, format!("{vss} resize shadowstorage /for=C: /on=C: /maxsize=50GB")),
        ("wbadmin-start", TERMINAL, &wb, format!("{wb} start backup -backupTarget:E: -include:C: -allCritical -quiet")),
        ("wbadmin-versions", TERMINAL, &wb, format!("{wb} get versions")),
        ("wbadmin-trim", SVCHOST, &wb, format!("{wb} delete backup -keepVersions:5 -quiet")),
        ("bcd-enum", TERMINAL, "bcdedit", "bcdedit /enum all".into()),
        ("bcd-hypervisor", TERMINAL, "bcdedit", "bcdedit /set hypervisorlaunchtype auto".into()),
        ("reagentc-info", TERMINAL, "reagentc", "reagentc /info".into()),
        ("reagentc-enable", TERMINAL, "reagentc", "reagentc /enable".into()),
        ("robocopy-mirror", CMD, "robocopy", r"robocopy C:\Users\tester\Documents E:\Backup\Documents /MIR /R:1 /W:1 /XD node_modules".into()),
        ("xcopy-usb", CMD, "xcopy", r"xcopy C:\Users\tester\Pictures E:\Photos /E /H /C /I /Y".into()),
        ("rclone-sync", TERMINAL, r"C:\Program Files\rclone\rclone.exe", r"rclone sync C:\Users\tester\Documents gdrive:Documents --progress".into()),
        ("restic-backup", SVCHOST, r"C:\Program Files\restic\restic.exe", r"restic -r E:\restic backup C:\Users\tester\Documents".into()),
        ("7z-password-own", TERMINAL, r"C:\Program Files\7-Zip\7z.exe", r"7z a -pMySecret -mhe=on E:\Backup\taxes.7z C:\Users\tester\Documents\Taxes\*".into()),
        ("acronis-vss", ACRONIS, "net", "net start vss".into()),
        ("fsutil-journal-query", TERMINAL, "fsutil", "fsutil usn queryjournal C:".into()),
        ("cipher-status", TERMINAL, "cipher", r"cipher /c C:\Users\tester\Documents".into()),
        ("reg-export", TERMINAL, "reg", r"reg export HKCU\Software\Vendor E:\Backup\vendor.reg /y".into()),
        ("reg-save-own", TERMINAL, "reg", r"reg save HKCU\Software\Vendor E:\Backup\vendor.hiv /y".into()),
        ("restore-point", TERMINAL, "powershell", r#"powershell -Command "Checkpoint-Computer -Description 'Before update' -RestorePointType MODIFY_SETTINGS""#.into()),
        ("list-shadow-cim", VEEAM, "powershell", format!("powershell -NoProfile -Command \"{}\"", veil!("Get-Cim·Instance Win32_Shadow·Copy | Select-Object ID,InstallDate"))),
    ] {
        add(c, a, id, ev(parent, program, &cmd));
    }
}

fn admin(c: &mut Vec<Case>) {
    let a = "admin scripts";
    for (id, parent, program, cmd) in [
        ("defender-status", TERMINAL, "powershell", r#"powershell -Command "Get-MpPreference | Select ExclusionPath""#.to_string()),
        ("defender-enable", TERMINAL, "powershell", r#"powershell -Command "Set-MpPreference -DisableRealtimeMonitoring $false""#.into()),
        ("defender-scan", TERMINAL, "powershell", r#"powershell -Command "Start-MpScan -ScanType QuickScan""#.into()),
        ("defender-update", SVCHOST, "mpcmdrun", r"MpCmdRun.exe -SignatureUpdate -MMPC".into()),
        ("firewall-show", TERMINAL, "netsh", "netsh advfirewall show allprofiles".into()),
        ("firewall-on", TERMINAL, "netsh", "netsh advfirewall set allprofiles state on".into()),
        ("winsock-reset", TERMINAL, "netsh", "netsh winsock reset".into()),
        ("wifi-list", TERMINAL, "netsh", "netsh wlan show profiles".into()),
        ("wifi-interfaces", TERMINAL, "netsh", "netsh wlan show interfaces".into()),
        ("eventlog-query", TERMINAL, "wevtutil", "wevtutil qe System /c:20 /rd:true /f:text".into()),
        ("eventlog-export", TERMINAL, "wevtutil", r"wevtutil epl Application C:\Logs\app.evtx".into()),
        ("eventlog-clear-app", TERMINAL, "wevtutil", "wevtutil cl VendorApp/Operational".into()),
        ("net-use", TERMINAL, "net", r"net use Z: \\nas\media /persistent:yes".into()),
        ("net-user-list", TERMINAL, "net", "net user".into()),
        ("net-localgroup-list", TERMINAL, "net", "net localgroup administrators".into()),
        ("sc-query", TERMINAL, "sc", "sc query WinDefend".into()),
        ("spooler-restart", TERMINAL, "net", "net stop spooler".into()),
        ("tasklist-svc", TERMINAL, "tasklist", "tasklist /svc /fi \"imagename eq svchost.exe\"".into()),
        ("schtasks-query", TERMINAL, "schtasks", "schtasks /query /fo LIST /v".into()),
        ("schtasks-own-script", TERMINAL, "schtasks", r#"schtasks /create /tn "Nightly backup" /tr "C:\Scripts\backup.cmd" /sc daily /st 02:00"#.into()),
        ("sfc", TERMINAL, "sfc", "sfc /scannow".into()),
        ("dism", TERMINAL, "dism", "DISM /Online /Cleanup-Image /RestoreHealth".into()),
        ("chkdsk", TERMINAL, "chkdsk", "chkdsk C: /scan".into()),
        ("gpupdate", TERMINAL, "gpupdate", "gpupdate /force".into()),
        ("wmic-cpu", TERMINAL, "wmic", "wmic cpu get name,numberofcores /format:list".into()),
        ("wmic-process-list", NODE, "wmic", "wmic process get processid,parentprocessid,commandline /format:csv".into()),
        ("reg-query-run", TERMINAL, "reg", r"reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into()),
        ("reg-explorer-tweak", TERMINAL, "reg", r"reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced /v HideFileExt /t REG_DWORD /d 0 /f".into()),
        ("reg-delete-run", TERMINAL, "reg", r"reg delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v OldApp /f".into()),
        ("attrib-clear", TERMINAL, "attrib", r"attrib -h -s E:\*.* /s /d".into()),
        ("bitlocker-status", TERMINAL, "manage-bde", "manage-bde -status C:".into()),
        ("ps-web-download-doc", TERMINAL, "powershell", veil!("powershell -Command \"Invoke-Web·Request https://download.example/report.csv -OutFile C:\\Data\\report.csv\"")),
        ("ps-rest-json", TERMINAL, "powershell", veil!("powershell -Command \"Invoke-Rest·Method https://api.github.com/repos/org/repo/releases/latest | Select tag_name\"")),
        ("ps-hidden-task", SVCHOST, "powershell", r"powershell.exe -NoProfile -WindowStyle Hidden -File C:\Scripts\sync-photos.ps1".into()),
        ("ps-services", TERMINAL, "powershell", r#"powershell -c "Get-Service | Where Status -eq Running""#.into()),
        ("ps-clear-own-log", TERMINAL, "powershell", r#"powershell -c "Clear-Content C:\Logs\app.log""#.into()),
        ("cmd-del-temp", TERMINAL, "cmd", r"cmd /c del /q /s %TEMP%\*.tmp".into()),
        ("cmd-del-own-bak", TERMINAL, "cmd", r"cmd /c del /q C:\src\app\*.bak".into()),
        ("cscript-slmgr", TERMINAL, "cscript", r"cscript //nologo C:\Windows\System32\slmgr.vbs /dli".into()),
        ("wscript-logon", "userinit", "wscript", r#"wscript.exe "\\corp.example\netlogon\map-drives.vbs""#.into()),
        ("psexec-signed", TERMINAL, r"C:\Program Files\Sysinternals\PsExec64.exe", r"PsExec64.exe -i -s cmd.exe".into()),
        ("procdump-own-app", TERMINAL, r"C:\Program Files\Sysinternals\procdump64.exe", r"procdump64.exe -ma VendorApp.exe C:\dumps".into()),
        ("mstsc", EXPLORER, "mstsc", r"mstsc.exe C:\Users\tester\Documents\office.rdp".into()),
        ("ps-remote-install", TERMINAL, "powershell", r#"powershell -c "Get-AppxPackage *Teams* | Remove-AppxPackage""#.into()),
        ("esentutl-check", TERMINAL, "esentutl", r"esentutl /mh C:\Data\store.edb".into()),
        ("cmdkey-add", TERMINAL, "cmdkey", "cmdkey /list".into()),
        ("diskpart", TERMINAL, "diskpart", r"diskpart /s C:\Scripts\list.txt".into()),
        ("takeown", TERMINAL, "takeown", r"takeown /f D:\Old /r /d y".into()),
    ] {
        add(c, a, id, ev(parent, program, &cmd));
    }
}

fn games(c: &mut Vec<Case>) {
    let a = "games and launchers";
    let game = r"D:\SteamLibrary\steamapps\common\Rocket\Rocket.exe";
    for (id, parent, program, cmd) in [
        ("steam-start", EXPLORER, STEAM, "steam.exe -silent".to_string()),
        ("steam-game", STEAM, game, format!("\"{game}\" -fullscreen")),
        (
            "steam-install-script",
            STEAM,
            "cmd",
            r#"cmd /c "D:\SteamLibrary\steamapps\common\Rocket\_CommonRedist\install.bat""#.into(),
        ),
        (
            "steam-directx",
            STEAM,
            r"D:\SteamLibrary\steamapps\common\Rocket\_CommonRedist\DirectX\DXSETUP.exe",
            "DXSETUP.exe /silent".into(),
        ),
        (
            "epic-launcher",
            EXPLORER,
            r"C:\Program Files (x86)\Epic Games\Launcher\Portal\Binaries\Win64\EpicGamesLauncher.exe",
            "EpicGamesLauncher.exe".into(),
        ),
        (
            "valorant-client",
            r"C:\Riot Games\Riot Client\RiotClientServices.exe",
            r"C:\Riot Games\VALORANT\live\VALORANT.exe",
            "VALORANT.exe -ares-deployment=ap".into(),
        ),
        ("battleye", game, r"C:\Program Files (x86)\Common Files\BattlEye\BEService.exe", "BEService.exe".into()),
        (
            "unity-crash-handler",
            game,
            r"D:\SteamLibrary\steamapps\common\Rocket\UnityCrashHandler64.exe",
            "UnityCrashHandler64.exe --attach 4400 2210".into(),
        ),
        (
            "minecraft-java",
            r"C:\XboxGames\Minecraft Launcher\Content\Minecraft.exe",
            r"C:\Users\tester\AppData\Local\Packages\Microsoft.4297127D64EC6_8wekyb3d8bbwe\LocalCache\Local\runtime\java-runtime-delta\bin\javaw.exe",
            "javaw.exe -Xmx4G -cp minecraft.jar net.minecraft.client.main.Main".into(),
        ),
        ("obs-capture", EXPLORER, r"C:\Program Files\obs-studio\bin\64bit\obs64.exe", "obs64.exe".into()),
        (
            "nvidia-container",
            SERVICES,
            r"C:\Program Files\NVIDIA Corporation\NvContainer\nvcontainer.exe",
            r#"nvcontainer.exe -s NvContainerLocalSystem -f "C:\ProgramData\NVIDIA\NvContainerLocalSystem.log""#.into(),
        ),
        ("game-mod-manager", EXPLORER, r"D:\Games\ModOrganizer\ModOrganizer.exe", "ModOrganizer.exe".into()),
        ("indie-unsigned", EXPLORER, r"D:\Games\Indie\indie.exe", "indie.exe".into()),
    ] {
        add(c, a, id, ev(parent, program, &cmd));
    }
}

fn everyday(c: &mut Vec<Case>) {
    let a = "everyday Windows use";
    let word_print = r"C:\Windows\splwow64.exe";
    for (id, parent, program, cmd) in [
        ("svchost-normal", "services", "svchost", r"C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule".to_string()),
        ("explorer-normal", "userinit", "explorer", r"C:\Windows\Explorer.EXE".into()),
        ("explorer-restart", "winlogon", "explorer", "explorer.exe".into()),
        ("runtimebroker", SVCHOST, "runtimebroker", r"C:\Windows\System32\RuntimeBroker.exe -Embedding".into()),
        ("dllhost", SVCHOST, "dllhost", r"C:\Windows\system32\DllHost.exe /Processid:{AB8902B4-09CA-4BB6-B78D-A8F59079A8D5}".into()),
        ("taskhostw", SVCHOST, "taskhostw", "taskhostw.exe Install $(Arg0)".into()),
        ("rundll32-control", EXPLORER, "rundll32", r"C:\Windows\System32\rundll32.exe shell32.dll,Control_RunDLL desk.cpl,,0".into()),
        ("rundll32-shimgvw", EXPLORER, "rundll32", r"rundll32.exe C:\Windows\System32\shimgvw.dll,ImageView_Fullscreen C:\Users\tester\Pictures\a.jpg".into()),
        ("rundll32-printui", EXPLORER, "rundll32", r#"rundll32 printui.dll,PrintUIEntry /o /n "HP LaserJet""#.into()),
        ("open-with", EXPLORER, "openwith", r"C:\Windows\system32\OpenWith.exe C:\Users\tester\Downloads\a.xyz".into()),
        ("rundll32-inetcpl", EXPLORER, "rundll32", "rundll32.exe inetcpl.cpl,ClearMyTracksByProcess 8".into()),
        ("word-open", EXPLORER, WORD, r#"WINWORD.EXE /n "C:\Users\tester\Documents\Resume.docx" /o """#.into()),
        ("word-print", WORD, word_print, r"C:\Windows\splwow64.exe 12288".into()),
        ("word-link", WORD, CHROME, r"chrome.exe --single-argument https://example.com/article".into()),
        ("excel-addin", r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE", r"C:\Program Files\Microsoft Office\root\vfs\ProgramFilesCommonX64\Microsoft Shared\OFFICE16\ai.exe", "ai.exe".into()),
        ("chrome-renderer", CHROME, CHROME, r"chrome.exe --type=renderer --lang=en-US --enable-features=x".into()),
        ("chrome-native-host", CHROME, "cmd", r#"C:\Windows\system32\cmd.exe /d /c "C:\Program Files\1Password\app\8\1Password-BrowserSupport.exe" chrome-extension://aeblfdkhhhdcdjpifhhbdiojplfjncoa/ < \\.\pipe\chrome.nativeMessaging.in > \\.\pipe\chrome.nativeMessaging.out"#.into()),
        ("notepad", EXPLORER, "notepad", r"notepad.exe C:\Users\tester\Desktop\todo.txt".into()),
        ("notepad-empty", EXPLORER, "notepad", r"C:\Windows\System32\notepad.exe".into()),
        ("terminal-ps", TERMINAL, "powershell", "powershell.exe".into()),
        ("bat-double-click", EXPLORER, "cmd", r#"C:\Windows\system32\cmd.exe /c ""C:\Users\tester\Desktop\clean.bat" ""#.into()),
        ("downloads-signed-setup", EXPLORER, SETUP, SETUP.into()),
        ("downloads-unsigned-tool", EXPLORER, r"C:\Users\tester\Downloads\rufus-4.6p.exe", "rufus-4.6p.exe".into()),
        ("dotted-name", EXPLORER, r"C:\Users\tester\Downloads\app.v2.1.exe", "app.v2.1.exe".into()),
        ("mshta-vendor", EXPLORER, "mshta", r#"mshta.exe "C:\Program Files\Vendor\about.hta""#.into()),
        ("hh-local-help", EXPLORER, r"C:\Windows\hh.exe", r#"hh.exe "C:\Program Files\Vendor\manual.chm""#.into()),
        ("zoom-meeting", CHROME, r"C:\Users\tester\AppData\Roaming\Zoom\bin\Zoom.exe", "Zoom.exe --url=zoommtg://zoom.us/join".into()),
        ("teams", EXPLORER, r"C:\Program Files\WindowsApps\MSTeams_24295.605.3225.8804_x64__8wekyb3d8bbwe\ms-teams.exe", "ms-teams.exe".into()),
        ("whatsapp", EXPLORER, r"C:\Program Files\WindowsApps\5319275A.WhatsAppDesktop_2.2450.6.0_x64__cv1g1gvanyjgm\WhatsApp.exe", "WhatsApp.exe".into()),
        ("tally", EXPLORER, r"C:\Program Files\TallyPrime\tally.exe", "tally.exe".into()),
        ("curl-weather", TERMINAL, "curl", "curl https://wttr.in/Kolkata".into()),
        ("curl-upload-own", TERMINAL, "curl", "curl -F file=@build.zip https://uploads.example.com/builds".into()),
    ] {
        add(c, a, id, ev(parent, program, &cmd));
    }
    let p = ev(PS, "conhost", r"\??\C:\Windows\system32\conhost.exe 0x4").under(&img("explorer"));
    add(c, a, "conhost-normal", p);
}
