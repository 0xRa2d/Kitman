# Installs Kitman-Setup.msi silently, checks the files and OCR, then uninstalls.
$ErrorActionPreference = "Stop"
$dir = Join-Path $env:LOCALAPPDATA "Programs\Kitman"
$msi = (Resolve-Path out\Kitman-Setup.msi).Path

$p = Start-Process msiexec.exe -ArgumentList "/i", "`"$msi`"", "/qn", "/l*v", "install.log" -Wait -PassThru
if ($p.ExitCode -ne 0) { Get-Content install.log -Tail 40; throw "install exited with $($p.ExitCode)" }
foreach ($f in "Kitman.exe", "_internal\assets\kitman.ico", "Tesseract-OCR\tesseract.exe", "Tesseract-OCR\tessdata\ara.traineddata") {
    if (-not (Test-Path "$dir\$f")) { throw "missing after install: $f" }
}
if (-not (Test-Path "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Kitman.lnk")) { throw "no Start menu shortcut" }
python .github/scripts/ocr_check.py "$dir\Tesseract-OCR\tesseract.exe"
if ($LASTEXITCODE -ne 0) { throw "OCR check failed on the installed copy" }

# leave something behind the way a user would, uninstall must clean it up
"{}" | Out-File "$dir\kitman_config.json"
New-Item -ItemType Directory "$env:LOCALAPPDATA\Kitman" -Force | Out-Null
"x" | Out-File "$env:LOCALAPPDATA\Kitman\session.dat"

$p = Start-Process msiexec.exe -ArgumentList "/x", "`"$msi`"", "/qn", "/l*v", "uninstall.log" -Wait -PassThru
if ($p.ExitCode -ne 0) { Get-Content uninstall.log -Tail 40; throw "uninstall exited with $($p.ExitCode)" }
foreach ($f in "$dir\Kitman.exe", "$dir\kitman_config.json", "$env:LOCALAPPDATA\Kitman") {
    if (Test-Path $f) { throw "uninstall left behind: $f" }
}
Write-Host "install, OCR and uninstall all fine"
