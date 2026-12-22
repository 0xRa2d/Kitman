# Puts a portable copy of Tesseract OCR (English + Arabic) in dist\Kitman\Tesseract-OCR,
# next to Kitman.exe. Kitman looks there first, so OCR works without installing anything.
$ErrorActionPreference = "Stop"

choco install tesseract -y --no-progress | Out-Null
$src = Join-Path $env:ProgramFiles "Tesseract-OCR"
if (-not (Test-Path "$src\tesseract.exe")) { throw "Tesseract was not installed at $src" }

$dst = "dist\Kitman\Tesseract-OCR"
Copy-Item $src $dst -Recurse

# only tesseract.exe is needed; the training tools and the uninstaller just add size
Get-ChildItem $dst -Filter *.exe | Where-Object Name -ne "tesseract.exe" | Remove-Item
# keep doc\: it holds the licences of Tesseract and the libraries it comes with
Remove-Item "$dst\tessdata\script" -Recurse -ErrorAction SilentlyContinue

# Arabic isn't part of the default install
$base = "https://github.com/tesseract-ocr/tessdata/raw/main"
foreach ($lang in "ara", "eng") {
    if (-not (Test-Path "$dst\tessdata\$lang.traineddata")) {
        Invoke-WebRequest "$base/$lang.traineddata" -OutFile "$dst\tessdata\$lang.traineddata"
    }
}

# Tesseract is Apache-2.0: ship its licence with it
Invoke-WebRequest "https://raw.githubusercontent.com/tesseract-ocr/tesseract/main/LICENSE" -OutFile "$dst\LICENSE.txt"

$langs = & "$dst\tesseract.exe" --list-langs 2>&1 | Out-String
Write-Host $langs
foreach ($lang in "ara", "eng") {
    if ($langs -notmatch "(?m)^$lang\s*$") { throw "language $lang missing from the bundled Tesseract" }
}
$size = (Get-ChildItem $dst -Recurse | Measure-Object Length -Sum).Sum / 1MB
Write-Host ("Tesseract-OCR folder: {0:N1} MB" -f $size)
