param(
    [string]$Configuration = "Release",
    [string]$Output = "publish"
)
$ErrorActionPreference = "Stop"
dotnet restore src/Winlocker.csproj
dotnet publish src/Winlocker.csproj -c $Configuration `
    -p:PublishSingleFile=true -p:SelfContained=false `
    -p:PlatformTarget=AnyCPU -o $Output
Write-Host "Done: $Output"
