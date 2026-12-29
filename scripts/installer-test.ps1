# Builds the installer from a folder with omnivault-app.exe and omnivault-host.exe, then installs, replaces and removes
# OmniVault on this computer and photographs the pages. For throw-away machines: it refuses to run where OmniVault is in use.
param([Parameter(Mandatory)][string]$Build, [Parameter(Mandatory)][string]$Pictures)
$ErrorActionPreference = 'Stop'

$data = "$env:APPDATA\OmniVault"
$places = @{ CURRENTUSER = "$env:LOCALAPPDATA\Programs\OmniVault"; ALLUSERS = "$env:ProgramFiles\OmniVault" }
$roots = @{ CURRENTUSER = 'HKCU:'; ALLUSERS = 'HKLM:' }
$menus = @{ CURRENTUSER = [Environment]::GetFolderPath('Programs'); ALLUSERS = [Environment]::GetFolderPath('CommonPrograms') }
foreach ($p in @($data) + $places.Values) { if (Test-Path $p) { throw "$p exists; this test is for a computer without OmniVault" } }

function Check($what, $ok) { if (-not $ok) { throw "failed: $what" }; Write-Host "ok: $what" }
function Run($exe, $options) { (Start-Process $exe $options -PassThru -Wait).ExitCode }
function Until($what, [scriptblock]$ready) {
    foreach ($i in 1..150) { $r = & $ready; if ($r) { return $r }; Start-Sleep -Milliseconds 200 }
    throw "waited in vain: $what"
}
function Mode { (Get-Content "$data\settings.json" -Raw | ConvertFrom-Json).updateMode }

Add-Type @"
using System; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class D {
 [DllImport("ntdll.dll")] public static extern int NtQueryInformationFile(SafeFileHandle h, IntPtr[] io, byte[] b, int n, int c);
 [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] public static extern SafeFileHandle CreateFile(string n, uint a, uint s, IntPtr p, uint c, uint f, IntPtr t);
}
"@
function Diag($f) {
  $h = [D]::CreateFile($f, 0x80, 7, 0, 3, 0, 0); $b = New-Object byte[] 4096
  $r = [D]::NtQueryInformationFile($h, (New-Object IntPtr[] 2), $b, 4096, 47); $n = [BitConverter]::ToUInt32($b, 0)
  Write-Host "users of ${f}: status $r"; for ($i = 0; $i -lt $n; $i++) { $id = [BitConverter]::ToInt64($b, 8 + 8 * $i); Write-Host $id (Get-Process -Id $id -ErrorAction Ignore).ProcessName }
  $h.Close(); $h = [D]::CreateFile($f, 0x10000, 7, 0, 3, 0, 0); Write-Host "open for delete: $($h.IsInvalid) $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"; $h.Close()
}

# the question about updates is only asked by builds with a key; debug builds take this throw-away one
$env:OV_DEV_UPDATE_KEY = 'RWRQMxWaKXg6tr+ygzRlT3CWJbVuH/MKHYeLmctdAu10CGaLTZBsxfp6'
$work = New-Item -ItemType Directory (Join-Path ([IO.Path]::GetTempPath()) "omnivault-installer-$PID")
$files = New-Item -ItemType Directory "$work\files"
$Pictures = (New-Item -ItemType Directory -Force $Pictures).FullName
Copy-Item "$Build\omnivault-app.exe", "$Build\omnivault-host.exe" $files
$version = (& "$files\omnivault-app.exe" --print-version | Out-String).Trim()
$setup = "$work\OmniVault-$version-windows-x86_64-setup.exe"
& "${env:ProgramFiles(x86)}\NSIS\makensis.exe" -V2 -WX "-DVERSION=$version" "-DFILES=$files" "-DOUT=$setup" "$PSScriptRoot\..\installer\omnivault.nsi"
Check "the installer is built for version $version" ($LASTEXITCODE -eq 0)

foreach ($mode in 'CURRENTUSER', 'ALLUSERS') {
    $place = $places[$mode]
    $key = "$($roots[$mode])\Software\Microsoft\Windows\CurrentVersion\Uninstall\OmniVault"
    $app = "$place\omnivault-app.exe"
    Check "$mode, silent: installs" ((Run $setup "/S /$mode") -eq 0)
    Check "$mode, silent: the app starts" ((& $app --print-version | Out-String).Trim() -eq $version)
    Check "$mode, silent: listed with version and folder" (((Get-ItemProperty $key).DisplayVersion -eq $version) -and ((Get-ItemProperty $key).InstallLocation -eq $place))
    Check "$mode, silent: start menu" (Test-Path "$($menus[$mode])\OmniVault.lnk")
    if ($mode -eq 'CURRENTUSER') {
        Check 'silent without an answer: the app still has to ask' ((Run $app '--update-question') -eq 0)
        Check 'silent with an answer' (((Run $setup '/S /UPDATES=notify') -eq 0) -and ((Mode) -eq 'notify'))
        Check 'the app does not ask again' ((Run $app '--update-question') -eq 1)
        Check 'the other way is refused' (((Run $setup '/S /ALLUSERS') -eq 3) -and -not (Test-Path $places.ALLUSERS))
    }

    $running = Start-Process $app -PassThru
    [void](Until 'the app runs' { (Run $app '--is-running') -eq 0 })
    $code = Run $setup "/S /$mode"
    if ($code -ne 0) { # says why
        Write-Host "exit code $code"
        & "$files\omnivault-app.exe" --install-files $place 2>&1 | Out-Host
        foreach ($t in 1..3) { Diag $app; Start-Sleep 5; & "$files\omnivault-app.exe" --install-files $place 2>&1 | Out-Host }
        Get-ChildItem $place -Recurse | Out-Host
    }
    Check "$mode, app running: replaced" ($code -eq 0)
    Check "$mode, app running: not removed" (((Run "$place\Uninstall.exe" "/S _?=$place") -ne 0) -and (Test-Path $app) -and (Test-Path $key))
    Stop-Process $running -Force
    $running.WaitForExit()

    Set-Content "$place\not-ours.txt" 'x'
    [void](Run "$place\Uninstall.exe" '/S') # goes on in a copy of itself
    [void](Until "$mode, removed" { -not (Test-Path $key) })
    [void](Until "$mode, files removed" { @(Get-ChildItem $place).Count -eq 1 })
    Check "$mode, removed: only a foreign file is left" (Test-Path "$place\not-ours.txt")
    Check "$mode, removed: start menu" (-not (Test-Path "$($menus[$mode])\OmniVault.lnk"))
    Check "$mode, removed: settings stay" (Test-Path "$data\settings.json")
    Remove-Item -Recurse $place
}

Add-Type -ReferencedAssemblies System.Drawing.Common, System.Drawing.Primitives, System.Windows.Forms -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Text;
public static class Win {
    delegate bool Each(IntPtr w, IntPtr p);
    [DllImport("user32.dll")] static extern bool EnumWindows(Each f, IntPtr p);
    [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr w, Each f, IntPtr p);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr w, out uint pid);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr w);
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr w, out Rectangle r);
    [DllImport("user32.dll")] static extern bool PrintWindow(IntPtr w, IntPtr dc, uint flags);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr w, StringBuilder s, int n);
    [DllImport("user32.dll")] static extern int GetWindowLong(IntPtr w, int i);
    [DllImport("user32.dll")] public static extern IntPtr GetDlgItem(IntPtr w, int id);
    [DllImport("user32.dll")] public static extern bool IsWindowEnabled(IntPtr w);
    [DllImport("user32.dll")] public static extern IntPtr SendMessage(IntPtr w, uint m, IntPtr a, IntPtr b);
    [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr w, uint m, IntPtr a, IntPtr b);
    public static IntPtr Dialog(int pid) {
        IntPtr found = IntPtr.Zero;
        EnumWindows((w, p) => { uint o; GetWindowThreadProcessId(w, out o); if (o == pid && IsWindowVisible(w) && GetDlgItem(w, 1) != IntPtr.Zero) found = w; return true; }, IntPtr.Zero);
        return found;
    }
    public static IntPtr[] Radios(IntPtr dialog) {
        var all = new List<IntPtr>();
        EnumChildWindows(dialog, (w, p) => {
            var s = new StringBuilder(64); GetClassName(w, s, 64);
            int kind = GetWindowLong(w, -16) & 15; // BS_RADIOBUTTON or BS_AUTORADIOBUTTON
            if (s.ToString() == "Button" && (kind == 4 || kind == 9) && IsWindowVisible(w)) all.Add(w);
            return true;
        }, IntPtr.Zero);
        return all.ToArray();
    }
    public static void Picture(IntPtr w, string file) {
        Rectangle r; GetWindowRect(w, out r); // holds left, top, right, bottom
        using (var b = new Bitmap(r.Width - r.X, r.Height - r.Y)) {
            using (var g = Graphics.FromImage(b)) { var dc = g.GetHdc(); PrintWindow(w, dc, 2); g.ReleaseHdc(dc); }
            b.Save(file);
        }
    }
}
'@
$zero = [IntPtr]::Zero
function Press($window) { [void][Win]::PostMessage($window, 0xF5, $zero, $zero) } # BM_CLICK
function Next { [Win]::GetDlgItem($dialog, 1) }
function NoneChosen($radios) { -not ($radios | Where-Object { [Win]::SendMessage($_, 0xF0, $zero, $zero) -ne 0 }) } # BM_GETCHECK

Remove-Item -Recurse $data
$languages = [ordered]@{ en = 1033; de = 1031; es = 1034; fr = 1036; it = 1040; pt = 1046; ja = 1041; zh = 2052 }
foreach ($l in $languages.Keys) {
    $p = Start-Process $setup "/LANG=$($languages[$l])" -PassThru
    $dialog = Until 'the window' { $w = [Win]::Dialog($p.Id); if ($w -ne $zero) { $w } }
    $radios = Until 'the first page' { $r = [Win]::Radios($dialog); if ($r.Count -eq 2) { , $r } }
    Start-Sleep -Milliseconds 300
    [Win]::Picture($dialog, "$Pictures\$l-1.png")
    Check "$l, first page: nothing chosen, Next waits" ((NoneChosen $radios) -and -not [Win]::IsWindowEnabled((Next)))
    Press $radios[1]
    [void](Until 'Next' { [Win]::IsWindowEnabled((Next)) })
    Press (Next)
    $radios = Until 'the second page' { $r = [Win]::Radios($dialog); if ($r.Count -eq 3) { , $r } }
    Start-Sleep -Milliseconds 300
    [Win]::Picture($dialog, "$Pictures\$l-2.png")
    Check "$l, updates: nothing chosen, Next waits" ((NoneChosen $radios) -and -not [Win]::IsWindowEnabled((Next)))
    if ($l -ne 'de') { Stop-Process $p -Force; $p.WaitForExit(); continue }
    Press $radios[2]
    [void](Until 'Next' { [Win]::IsWindowEnabled((Next)) })
    Press (Next)
    [void](Until 'the installation' { (Test-Path "$data\settings.json") -and (Mode) -eq 'off' })
    Start-Sleep 2
    [Win]::Picture($dialog, "$Pictures\$l-3.png")
    Check 'installed by hand: only for me, with the answer' (Test-Path "$($places.CURRENTUSER)\omnivault-app.exe")
    Stop-Process $p -Force
    $p.WaitForExit()
    [void](Run "$($places.CURRENTUSER)\Uninstall.exe" '/S')
    [void](Until 'removed' { -not (Test-Path $places.CURRENTUSER) })
    Remove-Item -Recurse $data
}
Remove-Item -Recurse $work
Write-Host 'The installer works.'
