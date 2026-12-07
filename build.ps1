param(
    [string]$Platform = "x64",
    [string]$Configuration = "Release"
)
$vsPlat = switch ($Platform) { "x86" { "Win32" } "x64" { "x64" } "ARM64" { "ARM64" } }
msbuild src/Winlocker.vcxproj /p:Configuration=$Configuration /p:Platform=$vsPlat /p:PlatformToolset=v143 /m
Write-Host "Output: src/bin/$Configuration/$vsPlat/svc.exe"
