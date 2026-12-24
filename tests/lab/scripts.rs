macro_rules! veil {
    ($text:literal) => {
        dwarpal::protection::behavior::cmdline::hide!($text)
    };
}
pub(crate) use veil;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    PowerShell,
    JScript,
    VbScript,
    Batch,
    Python,
}

#[derive(Debug, Clone)]
pub struct Script {
    pub id: &'static str,
    pub language: Language,
    pub file: &'static str,
    pub text: String,
}

fn good(id: &'static str, language: Language, file: &'static str, text: String) -> Script {
    Script { id, language, file, text }
}

pub fn all() -> Vec<Script> {
    use Language::*;
    vec![
        good(
            "ps-build",
            PowerShell,
            "build.ps1",
            "param([string]$Configuration='Release')\n$ErrorActionPreference='Stop'\ndotnet restore\ndotnet build -c $Configuration\nif ($LASTEXITCODE -ne 0) { throw 'build failed' }\nCompress-Archive -Path bin\\$Configuration\\* -DestinationPath out.zip -Force\n".into(),
        ),
        good(
            "ps-download-release",
            PowerShell,
            "get-tool.ps1",
            veil!("$r=Invoke-Rest·Method https://api.github.com/repos/org/tool/releases/latest\n$a=$r.assets | Where-Object name -like '*win64.zip'\nInvoke-Web·Request $a.browser_download_url -OutFile tool.zip\nif ((Get-FileHash tool.zip).Hash -ne $r.body.Trim()) { throw 'bad hash' }\nExpand-Archive tool.zip C:\\Tools -Force\n"),
        ),
        good(
            "ps-package-manager-setup",
            PowerShell,
            "install.ps1",
            veil!("$url='https://community.example.org/api/v2/package/tool'\n$file=Join-Path $env:TEMP 'tool.zip'\n(Ne·w-Object Net.Web·Client).Download·File($url,$file)\nExpand-Archive $file $env:ProgramData\\tool -Force\n"),
        ),
        good(
            "ps-backup",
            PowerShell,
            "backup.ps1",
            "$d=Get-Date -Format yyyyMMdd\nCompress-Archive $HOME\\Documents E:\\Backup\\docs-$d.zip\nGet-ChildItem E:\\Backup\\*.zip | Sort-Object LastWriteTime -Descending | Select-Object -Skip 14 | Remove-Item\n".into(),
        ),
        good(
            "ps-shadow-report",
            PowerShell,
            "report.ps1",
            veil!("Get-Cim·Instance Win32_Shadow·Copy | Select-Object ID, InstallDate, VolumeName | Export-Csv shadows.csv\n"),
        ),
        good(
            "ps-defender-report",
            PowerShell,
            "defender.ps1",
            veil!("$p=Get-Mp·Preference\n[pscustomobject]@{RealTimeOff=$p.Disable·RealtimeMonitoring;Paths=$p.Exclusion·Path -join ';'} | Format-List\nUpdate-MpSignature\n"),
        ),
        good(
            "ps-profile",
            PowerShell,
            "profile.ps1",
            veil!("oh-my-posh init pwsh --config ~/theme.json | Invoke-Expr·ession\nSet-Alias ll Get-ChildItem\nfunction gs { git status }\n"),
        ),
        good(
            "ps-protect-own-token",
            PowerShell,
            "protect.ps1",
            "$s=Read-Host -AsSecureString\n$s | ConvertFrom-SecureString | Set-Content token.txt\n".into(),
        ),
        good(
            "ps-service-check",
            PowerShell,
            "services.ps1",
            "Get-Service | Where-Object {$_.StartType -eq 'Automatic' -and $_.Status -ne 'Running'} | ForEach-Object { Write-Host $_.Name; Start-Service $_.Name }\n".into(),
        ),
        good(
            "ps-tcp-check",
            PowerShell,
            "ports.ps1",
            veil!("foreach($p in 80,443){$c=New-Object Net.Sockets.Tcp·Client;try{$c.Connect('server01',$p);\"$p open\"}catch{\"$p closed\"}finally{$c.Dispose()}}\n"),
        ),
        good(
            "ps-base64-image",
            PowerShell,
            "icon.ps1",
            "$b=[Convert]::ToBase64String([IO.File]::ReadAllBytes('icon.png'))\n\"<img src='data:image/png;base64,$b'>\" | Set-Content icon.html\n".into(),
        ),
        good(
            "ps-base64-json",
            PowerShell,
            "jwt.ps1",
            veil!("$p=$token.Split('.')[1]\n[Text.Encoding]::UTF8.GetString([Convert]::From·Base64·String($p)) | ConvertFrom-Json\n"),
        ),
        good(
            "ps-add-type-window",
            PowerShell,
            "minimize.ps1",
            "Add-Type '[DllImport(\"user32.dll\")] public static extern bool ShowWindow(IntPtr h,int c);' -Name W -Namespace N\n[N.W]::ShowWindow((Get-Process notepad).MainWindowHandle,2)\n".into(),
        ),
        good(
            "ps-task-own-program",
            PowerShell,
            "schedule.ps1",
            veil!("$a=New-Scheduled·TaskAction -Execute 'C:\\Program Files\\Backup\\backup.exe'\n$t=New-ScheduledTaskTrigger -Daily -At 3am\nRegister-Scheduled·Task -TaskName 'Nightly backup' -Action $a -Trigger $t\n"),
        ),
        good(
            "ps-editor-shell",
            PowerShell,
            "shellIntegration.ps1",
            "if ($env:VSCODE_INJECTION -eq '1') { if (Test-Path $PROFILE) { . $PROFILE } }\nfunction Global:Prompt() { $r = \"$([char]0x1b)]633;D`a\"; return $r }\n".into(),
        ),
        good(
            "js-node-server",
            JScript,
            "server.js",
            "const http=require('http');\nhttp.createServer((q,r)=>{r.end('ok')}).listen(process.env.PORT||3000);\n".into(),
        ),
        good(
            "js-wsh-shortcut",
            JScript,
            "shortcut.js",
            veil!("var s=new Active·XObject('WScript.Sh·ell');\nvar l=s.CreateShortcut(s.SpecialFolders('Desktop')+'\\\\Reports.lnk');\nl.TargetPath='\\\\\\\\server\\\\reports';\nl.Save();\n"),
        ),
        good(
            "js-minified",
            JScript,
            "bundle.min.js",
            "!function(e,t){\"object\"==typeof exports?module.exports=t():e.lib=t()}(this,function(){var n={};return n.add=function(e,t){return e+t},n.hex=function(e){return\"\\x23\"+e.toString(16)},n});\n".into(),
        ),
        good(
            "vbs-map-drive",
            VbScript,
            "logon.vbs",
            "Set n=CreateObject(\"WScript.Network\")\nn.MapNetworkDrive \"H:\",\"\\\\fs01\\home\\\" & n.UserName\nn.AddWindowsPrinterConnection \"\\\\print01\\hp\"\n".into(),
        ),
        good(
            "vbs-hidden-backup",
            VbScript,
            "backup.vbs",
            veil!("Set s=CreateObject(\"WScript.Sh·ell\")\ns.Run \"C:\\Scripts\\backup.cmd\",0,True\n"),
        ),
        good(
            "bat-clean-build",
            Batch,
            "clean.bat",
            "@echo off\r\nsetlocal\r\nset OUT=%~dp0out\r\nif exist \"%OUT%\" rmdir /s /q \"%OUT%\"\r\nmkdir \"%OUT%\"\r\nxcopy /y /s src \"%OUT%\"\r\n".into(),
        ),
        good(
            "bat-gradlew",
            Batch,
            "gradlew.bat",
            "@rem Gradle startup script for Windows\r\nset DIRNAME=%~dp0\r\n\"%JAVA_HOME%\\bin\\java.exe\" -classpath \"%DIRNAME%\\gradle\\wrapper\\gradle-wrapper.jar\" org.gradle.wrapper.GradleWrapperMain %*\r\n".into(),
        ),
        good(
            "bat-shadow-list",
            Batch,
            "check.bat",
            veil!("@echo off\r\nvss·admin list shadows\r\nvss·admin list writers | findstr /i error\r\nwb·admin get versions\r\n"),
        ),
        good(
            "bat-verify-hash",
            Batch,
            "verify.cmd",
            veil!("@echo off\r\ncert·util -hashfile %1 SHA256 | findstr /v hash\r\n"),
        ),
        good(
            "py-requests",
            Python,
            "report.py",
            "import requests, csv\nrows=requests.get('https://api.example.com/sales').json()\nwith open('sales.csv','w',newline='') as f:\n    w=csv.DictWriter(f,rows[0].keys());w.writeheader();w.writerows(rows)\n".into(),
        ),
        good(
            "py-setup",
            Python,
            "setup.py",
            "from setuptools import setup, find_packages\nsetup(name='tool',version='1.0.0',packages=find_packages(),install_requires=['requests'])\n".into(),
        ),
        good(
            "py-encrypt-own-notes",
            Python,
            "vault.py",
            "from cryptography.fernet import Fernet\nkey=Fernet.generate_key()\nopen('vault.key','wb').write(key)\nopen('notes.enc','wb').write(Fernet(key).encrypt(open('notes.txt','rb').read()))\n".into(),
        ),
    ]
}

pub fn base64(data: &[u8]) -> String {
    const SET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            out.push(if i <= c.len() { SET[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}
