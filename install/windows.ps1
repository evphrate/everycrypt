# Check if running as administrator
if (-NOT ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")) {
    Write-Warning "Please run this script as Administrator"
    break
}

Write-Host "Installing Rust..." -ForegroundColor Green
Invoke-WebRequest -Uri https://win.rustup.rs/x86_64 -OutFile rustup-init.exe
Start-Process -FilePath .\rustup-init.exe -ArgumentList "-y", "--default-toolchain", "stable" -Wait
Remove-Item rustup-init.exe

$env:Path += ";$HOME\.cargo\bin"

Write-Host "Installing Git..." -ForegroundColor Green
winget install --id Git.Git -e --source winget

Write-Host "Cloning and compiling EveryCrypt..." -ForegroundColor Green
git clone https://github.com/evphrate/everycrypt.git
Set-Location everycrypt
cargo build --release

Write-Host "Installing..." -ForegroundColor Green
Copy-Item target/release/everycrypt.exe -Destination "$env:ProgramFiles\EveryCrypt\" -Force

Write-Host "Cleaning up..." -ForegroundColor Green
Set-Location ..
Remove-Item -Recurse -Force everycrypt

Write-Host "EveryCrypt installed successfully!" -ForegroundColor Green
