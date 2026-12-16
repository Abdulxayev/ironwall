# Install the latest IronWall release as a Windows service.
# Run from an elevated PowerShell:  irm https://raw.githubusercontent.com/Abdulxayev/ironwall/main/install.ps1 | iex
$ErrorActionPreference = "Stop"
$Repo = if ($env:IRONWALL_REPO) { $env:IRONWALL_REPO } else { "Abdulxayev/ironwall" }
$Version = if ($env:IRONWALL_VERSION) { $env:IRONWALL_VERSION } else { "latest" }
$arch = if ([Environment]::Is64BitOperatingSystem) { "x86_64-pc-windows-msvc" } else { throw "32-bit Windows is not supported" }
$archive = "ironwall-$arch.tar.gz"
if ($Version -eq "latest") {
    $base = "https://github.com/$Repo/releases/latest/download"
} else {
    $base = "https://github.com/$Repo/releases/download/$Version"
}
$tmp = Join-Path $env:TEMP ("ironwall-" + [guid]::NewGuid().ToString("n"))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    Invoke-WebRequest -Uri "$base/$archive" -OutFile (Join-Path $tmp $archive)
    Invoke-WebRequest -Uri "$base/SHA256SUMS" -OutFile (Join-Path $tmp "SHA256SUMS")
    $expected = (Select-String -Path (Join-Path $tmp "SHA256SUMS") -Pattern " $archive$").Line.Split(" ")[0].ToLower()
    $actual = (Get-FileHash -Algorithm SHA256 (Join-Path $tmp $archive)).Hash.ToLower()
    if ($expected -ne $actual) { throw "Checksum mismatch for $archive" }
    tar -xzf (Join-Path $tmp $archive) -C $tmp
    $dest = Join-Path $env:ProgramFiles "IronWall"
    $data = Join-Path $env:ProgramData "IronWall"
    New-Item -ItemType Directory -Force -Path $dest, $data | Out-Null
    Copy-Item (Join-Path $tmp "ironwall\ironwall.exe") (Join-Path $dest "ironwall.exe") -Force
    $bin = "`"$dest\ironwall.exe`" --service --data-dir `"$data`""
    sc.exe stop IronWall | Out-Null
    sc.exe delete IronWall | Out-Null
    sc.exe create IronWall binPath= $bin start= auto DisplayName= "IronWall SIEM and WAF" | Out-Null
    sc.exe description IronWall "IronWall SIEM and web application firewall" | Out-Null
    sc.exe start IronWall | Out-Null
    Write-Host "IronWall service started. Data directory: $data"
    Write-Host "The setup token, if required, is in the service log."
} finally {
    Remove-Item -Recurse -Force $tmp
}
