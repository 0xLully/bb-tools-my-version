<#
Validate presence of external recon binaries required by the toolkit.
Usage: pwsh ./scripts/bootstrap_tools.ps1
#>

$tools = @(
    "subfinder",
    "amass",
    "findomain",
    "nmap",
    "ffuf",
    "feroxbuster",
    "httpx",
    "gowitness"
)

foreach ($tool in $tools) {
    $path = Get-Command $tool -ErrorAction SilentlyContinue
    if ($null -eq $path) {
        Write-Host "[MISSING] $tool not found in PATH" -ForegroundColor Yellow
    }
    else {
        Write-Host "[OK] $tool -> $($path.Path)" -ForegroundColor Green
    }
}
