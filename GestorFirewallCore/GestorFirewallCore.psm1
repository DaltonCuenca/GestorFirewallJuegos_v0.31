# ==============================================================================
# GestorFirewallCore.psm1  -  Cargador del modulo
# ==============================================================================
# Carga primero los helpers privados y luego las funciones publicas. Si algun
# archivo no se puede cargar (error de sintaxis, etc.) el modulo FALLA con un
# mensaje claro, en vez de quedar medio cargado y romper despues en pleno uso.

$privateDir = Join-Path $PSScriptRoot 'Private'
$publicDir  = Join-Path $PSScriptRoot 'Public'

$private = @()
if (Test-Path -LiteralPath $privateDir) {
    $private = @(Get-ChildItem -LiteralPath $privateDir -Filter '*.ps1' -File -ErrorAction SilentlyContinue)
}
$public = @()
if (Test-Path -LiteralPath $publicDir) {
    $public = @(Get-ChildItem -LiteralPath $publicDir -Filter '*.ps1' -File -ErrorAction SilentlyContinue)
}

$erroresCarga = [System.Collections.Generic.List[string]]::new()
foreach ($file in (@($private) + @($public))) {
    try {
        . $file.FullName
    } catch {
        $erroresCarga.Add("'$($file.Name)': $($_.Exception.Message)")
    }
}
if ($erroresCarga.Count -gt 0) {
    throw ("GestorFirewallCore no se pudo cargar:`n  " + ($erroresCarga -join "`n  "))
}

# El filtrado final de lo publico lo hace FunctionsToExport en el manifiesto (.psd1).
Export-ModuleMember -Function '*'
