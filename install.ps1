param(
  [string]$Version = "latest",
  [string]$InstallDir = $(if ($env:CBASH_INSTALL_DIR) { $env:CBASH_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "cbash\bin" }),
  [switch]$FromSource,
  [switch]$NoSetup,
  [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$Repo = "ricfulop/cbash"
$Target = "x86_64-pc-windows-msvc"

Write-Host "cbash installer - one POSIX shell for every AI CLI, free model, and compute box."

function Install-FromSource {
  $cargo = Get-Command cargo -ErrorAction SilentlyContinue
  if (-not $cargo) {
    throw "cargo is required for source installation. Install Rust from https://rustup.rs"
  }
  if ($DryRun) {
    Write-Host "[dry-run] cargo install --git https://github.com/$Repo.git --locked --force"
    return
  }
  & cargo install --git "https://github.com/$Repo.git" --locked --force
}

if ($FromSource) {
  Install-FromSource
  exit 0
}

$Tag = $Version
if ($Tag -eq "latest") {
  try {
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "cbash-installer" }
    $Tag = $release.tag_name
  } catch {
    if ($DryRun) {
      $Tag = "v0.3.0"
    } else {
      Write-Warning "No published GitHub Release found yet; falling back to source install."
      Install-FromSource
      exit 0
    }
  }
}

$Archive = "cbash-$Tag-$Target.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
$ArchiveUrl = "$BaseUrl/$Archive"
$ChecksumsUrl = "$BaseUrl/checksums.txt"

if ($DryRun) {
  Write-Host "target:      $Target"
  Write-Host "tag:         $Tag"
  Write-Host "archive_url: $ArchiveUrl"
  Write-Host "checksums:   $ChecksumsUrl"
  Write-Host "install_dir: $InstallDir"
  exit 0
}

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("cbash-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
  $ArchivePath = Join-Path $TmpDir $Archive
  Write-Host "Downloading $Archive ($Tag)..."
  try {
    Invoke-WebRequest -Uri $ArchiveUrl -OutFile $ArchivePath -UseBasicParsing
  } catch {
    Write-Warning "Prebuilt archive unavailable for $Target; falling back to source install."
    Install-FromSource
    exit 0
  }

  $ChecksumsPath = Join-Path $TmpDir "checksums.txt"
  Invoke-WebRequest -Uri $ChecksumsUrl -OutFile $ChecksumsPath -UseBasicParsing
  $line = Get-Content $ChecksumsPath | Where-Object { $_ -match "\s+\*?$([regex]::Escape($Archive))$" } | Select-Object -First 1
  if (-not $line) {
    throw "checksums.txt has no SHA-256 entry for $Archive; refusing unverified install."
  }
  $expected = ($line -split '\s+')[0].ToLowerInvariant()
  $actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($actual -ne $expected) {
    throw "SHA-256 mismatch for $Archive (expected $expected, got $actual)"
  }
  Write-Host "SHA-256 verified ($actual)."

  Expand-Archive -Path $ArchivePath -DestinationPath $TmpDir -Force
  $Bin = Get-ChildItem -Path $TmpDir -Filter "cbash.exe" -Recurse | Select-Object -First 1
  if (-not $Bin) {
    throw "cbash.exe not found inside $Archive"
  }

  New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
  $InstalledBin = Join-Path $InstallDir "cbash.exe"
  Copy-Item -Path $Bin.FullName -Destination $InstalledBin -Force

  $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
  if (-not $userPath) { $userPath = "" }
  $parts = $userPath -split ';' | Where-Object { $_ }
  if ($parts -notcontains $InstallDir) {
    [Environment]::SetEnvironmentVariable("Path", (($parts + $InstallDir) -join ';'), "User")
    Write-Host "Added $InstallDir to your user PATH. Open a new terminal to pick it up."
  }

  Write-Host "Installed cbash to $InstalledBin"

  if (-not $NoSetup -and $env:CBASH_NO_SETUP -ne "1") {
    Write-Host "`nScanning known local CLI folders (read-only, zero secrets copied)..."
    try { & $InstalledBin accounts } catch {}

    if ([Environment]::UserInteractive -and -not [Console]::IsInputRedirected) {
      Write-Host "`nLocal model analytics is ON by default (stored only on this machine)."
      $reply = Read-Host "Contribute fully anonymized model/token counts (zero prompts, paths, or emails) to the Tokenmaxxing Model Leaderboard (https://cbash.ai/tokenmaxxing/)? [y/N]"
      if ($reply -match '^(y|yes)$') {
        try { & $InstalledBin analytics --opt-in -q | Out-Null } catch {}
        Write-Host "Opted in to Tokenmaxxing Leaderboard (run 'cbash analytics --opt-out' anytime)."
      } else {
        Write-Host "Keeping analytics local-only (run 'cbash analytics --opt-in' anytime)."
      }
    }
  }

  Write-Host "Next step: run 'cbash setup' to save discovered accounts into config.toml."
} finally {
  Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
