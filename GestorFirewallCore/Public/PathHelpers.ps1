# ==============================================================================
# PathHelpers.ps1  -  Utilidades de rutas (nucleo, sin salida de consola)
# ==============================================================================

function Get-NormalizedPath {
    <#
    .SYNOPSIS
        Normaliza una ruta para comparacion: recorta espacios, comillas y el
        separador final. Conserva la barra de una raiz de unidad ("C:\").
        Devuelve $null si la entrada esta vacia.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][AllowNull()][AllowEmptyString()][string]$Path
    )
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $p = $Path.Trim().Trim('"').Trim()
    if ($p.Length -eq 0) { return $null }
    $t = $p.TrimEnd('\', '/')
    if ($t.Length -eq 0)         { return '\' }
    if ($t -match '^[A-Za-z]:$') { return ($t + '\') }
    return $t
}

function Test-SamePath {
    <#
    .SYNOPSIS
        Compara dos rutas de forma insensible a mayusculas/minusculas y tolerante
        al separador final. Las rutas de Windows no distinguen mayusculas.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()][AllowEmptyString()][string]$A,
        [AllowNull()][AllowEmptyString()][string]$B
    )
    $na = Get-NormalizedPath $A
    $nb = Get-NormalizedPath $B
    if (-not $na -or -not $nb) { return $false }
    return $na.Equals($nb, [System.StringComparison]::OrdinalIgnoreCase)
}

function Get-HashRuta {
    <#
    .SYNOPSIS
        Hash corto y determinista (SHA-256 en hex minuscula) de una ruta
        normalizada e insensible a mayusculas. Sirve como identificador estable
        de un ejecutable. Devuelve $null si la ruta esta vacia.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][AllowNull()][AllowEmptyString()][string]$Path,
        [ValidateRange(4, 64)][int]$Length = 12
    )
    $n = Get-NormalizedPath $Path
    if (-not $n) { return $null }
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($n.ToLowerInvariant())
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash($bytes) } finally { $sha.Dispose() }
    $hex = [System.BitConverter]::ToString($hash).Replace('-', '').ToLowerInvariant()
    return $hex.Substring(0, $Length)
}

function Test-RutaProtegida {
    <#
    .SYNOPSIS
        Verdadero si la ruta es (o esta dentro de) la carpeta de Windows
        (%SystemRoot%). Bloquear ejecutables de sistema (svchost, powershell...)
        romperia la red o el propio equipo, asi que nunca se escanean ni se
        crean reglas sobre ellos.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()][AllowEmptyString()][string]$Path
    )
    $p = Get-NormalizedPath $Path
    if (-not $p) { return $false }
    # Resolver '..' y rutas relativas para que no sirvan de atajo.
    try { $p = Get-NormalizedPath ([System.IO.Path]::GetFullPath($p)) } catch { }

    $raiz = $env:SystemRoot
    if (-not $raiz) { $raiz = $env:windir }
    $raiz = Get-NormalizedPath $raiz
    if (-not $raiz -or -not $p) { return $false }

    if ($p.Equals($raiz, [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
    return ($p.StartsWith($raiz + '\', [System.StringComparison]::OrdinalIgnoreCase) -or
        $p.StartsWith($raiz + '/', [System.StringComparison]::OrdinalIgnoreCase))
}
