[CmdletBinding()]
param (
    [string]$Target = "current",
    [string]$Version = "v1.0.0-aetheria",
    [switch]$Upx
)

$ErrorActionPreference = "Stop"

if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    Write-Error "Go compiler was not found in PATH."
    exit 1
}

Set-Location $PSScriptRoot

$BuildDir = Join-Path $PSScriptRoot "build"
if (-not (Test-Path $BuildDir)) {
    New-Item -ItemType Directory -Path $BuildDir | Out-Null
}

$CurrentOS = (go env GOOS).Trim()
$CurrentArch = (go env GOARCH).Trim()

$Targets = @()
if ($Target -eq "current") {
    $Targets += "$CurrentOS/$CurrentArch"
} elseif ($Target -eq "all") {
    $Targets += @("windows/amd64", "windows/arm64", "linux/amd64", "linux/arm64")
} else {
    $Targets += $Target.Split(",")
}

$Date = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$Toolchain = (go version).Trim()
if ($Toolchain.StartsWith("go version ")) {
    $Toolchain = $Toolchain.Substring(11)
}
$Commit = "aetheria-main"
$Pkg = "github.com/apernet/hysteria/app/v2/cmd"

Write-Host "==========================================" -ForegroundColor Cyan
Write-Host " Building Aetheria Binary" -ForegroundColor Green
Write-Host " Version:   $Version" -ForegroundColor Yellow
Write-Host " Toolchain: $Toolchain" -ForegroundColor Gray
Write-Host "==========================================" -ForegroundColor Cyan

foreach ($t in $Targets) {
    $parts = $t.Trim().Split("/")
    if ($parts.Length -ne 2) {
        Write-Warning "Invalid target format '$t'. Expected 'os/arch' (e.g. windows/amd64)"
        continue
    }
    $goos = $parts[0]
    $goarch = $parts[1]

    $outName = "aetheria-$goos-$goarch"
    if ($goos -eq "windows") {
        $outName += ".exe"
    }
    $outFile = Join-Path $BuildDir $outName

    Write-Host "`n--> Compiling for $goos/$goarch..." -ForegroundColor Cyan

    $env:GOOS = $goos
    $env:GOARCH = $goarch
    $env:CGO_ENABLED = "0"

    $cleanToolchain = $Toolchain -replace '\s+', '_'
    $ldflags = "-s -w -X $Pkg.appVersion=$Version -X $Pkg.appDate=$Date -X $Pkg.appType=release -X $Pkg.appToolchain=$cleanToolchain -X $Pkg.appCommit=$Commit -X $Pkg.appPlatform=$goos -X $Pkg.appArch=$goarch"

    & go build -trimpath "-ldflags=$ldflags" -o $outFile ./app
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Build failed for $goos/$goarch"
        exit $LASTEXITCODE
    }

    $sizeMb = [math]::Round((Get-Item $outFile).Length / 1MB, 2)
    Write-Host "Build complete: $outName ($sizeMb MB)" -ForegroundColor Green

    if ($goos -eq $CurrentOS -and $goarch -eq $CurrentArch) {
        $primaryExe = Join-Path $BuildDir ("aetheria" + $(if ($goos -eq "windows") { ".exe" } else { "" }))
        Copy-Item -Path $outFile -Destination $primaryExe -Force
        Write-Host "Created primary executable: $primaryExe" -ForegroundColor Magenta
    }

    if ($Upx) {
        if (Get-Command upx -ErrorAction SilentlyContinue) {
            Write-Host "Compressing with UPX..." -ForegroundColor Yellow
            & upx --best --lzma $outFile
        } else {
            Write-Warning "UPX not found on PATH. Skipping compression."
        }
    }
}

Write-Host "`nAll targets built successfully in $BuildDir\" -ForegroundColor Green
