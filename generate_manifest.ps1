$files = Get-ChildItem -Path "docs" -Filter "*.md" | Select-Object -ExpandProperty Name
$manifest = @()
foreach ($file in $files) {
    $manifest += $file
}
$manifest | ConvertTo-Json | Out-File "docs/manifest.json" -Encoding utf8
Write-Host "Generated docs/manifest.json with $($manifest.Count) files."
