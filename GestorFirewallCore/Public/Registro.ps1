# ==============================================================================
# Registro.ps1  -  Persistencia del registro de reglas (JSON)
# ==============================================================================
# El "registro" es un hashtable con:
#   Fecha              : string
#   RutasBase          : List[string]
#   RutaActiva         : string
#   CarpetasProcesadas : HashSet[string] (rutas normalizadas, sin distinguir
#                        mayusculas). Es un valor DERIVADO: carpetas de juego que
#                        tienen al menos una regla registrada (Sync-CarpetasProcesadas).
#   ReglasCreadas      : List[hashtable] con { Id, NombreRegla, RutaEXE,
#                        CarpetaJuego, FechaCreacion, Legado }
#
# Se pasa por referencia y las funciones mutan sus propiedades. Las colecciones
# son tipadas (List/HashSet) para evitar la reasignacion O(n) de arreglos con '+='.

function New-RegistroVacio {
    <#
    .SYNOPSIS
        Devuelve un registro vacio con la forma canonica.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()
    return @{
        Fecha              = ''
        RutasBase          = [System.Collections.Generic.List[string]]::new()
        RutaActiva         = ''
        CarpetasProcesadas = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        ReglasCreadas      = [System.Collections.Generic.List[hashtable]]::new()
    }
}

function New-EntradaRegla {
    <#
    .SYNOPSIS
        Crea una entrada de ReglasCreadas con la forma canonica.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)][string]$NombreRegla,
        [Parameter(Mandatory)][string]$RutaEXE,
        [Parameter(Mandatory)][string]$CarpetaJuego,
        [string]$FechaCreacion = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'),
        [bool]$Legado = $false
    )
    return @{
        Id            = $Id
        NombreRegla   = $NombreRegla
        RutaEXE       = $RutaEXE
        CarpetaJuego  = $CarpetaJuego
        FechaCreacion = $FechaCreacion
        Legado        = $Legado
    }
}

function Convert-DatosARegistro {
    # Privado: valida/normaliza el objeto devuelto por ConvertFrom-Json.
    # Lanza FormatException si la estructura no es la esperada.
    param($Data)

    if ($null -eq $Data -or $Data -isnot [System.Management.Automation.PSCustomObject]) {
        throw [System.FormatException]::new('El JSON no tiene la estructura esperada (se esperaba un objeto).')
    }
    $reg   = New-RegistroVacio
    $props = @($Data.PSObject.Properties.Name)

    if ($props -contains 'Fecha') { $reg.Fecha = [string]$Data.Fecha }

    if (($props -contains 'RutasBase') -and $Data.RutasBase) {
        foreach ($r in @($Data.RutasBase)) {
            if (-not $r) { continue }
            $ruta = [string]$r
            $dup = $false
            foreach ($x in $reg.RutasBase) { if (Test-SamePath $x $ruta) { $dup = $true; break } }
            if (-not $dup) { $reg.RutasBase.Add($ruta) }
        }
    }

    if (($props -contains 'RutaActiva') -and $Data.RutaActiva) {
        $reg.RutaActiva = [string]$Data.RutaActiva
    }

    if (($props -contains 'ReglasCreadas') -and $Data.ReglasCreadas) {
        $ids = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($r in @($Data.ReglasCreadas)) {
            if (-not $r -or -not $r.NombreRegla -or -not $r.RutaEXE) { continue }
            $rp     = @($r.PSObject.Properties.Name)
            $rutaExe = [string]$r.RutaEXE

            # Registros de v0.3 no traian Id: sus reglas del firewall tienen Name
            # aleatorio y se localizan por DisplayName (Legado = $true).
            $legado = $true
            $id     = $null
            if (($rp -contains 'Id') -and $r.Id) { $id = [string]$r.Id; $legado = $false }
            if ($rp -contains 'Legado')          { $legado = [bool]$r.Legado }
            if (-not $id)                        { $id = Get-IdRegla -RutaEXE $rutaExe }

            if (-not $ids.Add($id)) { continue }   # entrada duplicada: conservar la primera

            $fechaC = ''
            if ($rp -contains 'FechaCreacion') { $fechaC = [string]$r.FechaCreacion }
            $reg.ReglasCreadas.Add((New-EntradaRegla -Id $id -NombreRegla ([string]$r.NombreRegla) `
                        -RutaEXE $rutaExe -CarpetaJuego ([string]$r.CarpetaJuego) `
                        -FechaCreacion $fechaC -Legado $legado))
        }
    }

    # CarpetasProcesadas se deriva de las reglas: nunca puede quedar desincronizada.
    Sync-CarpetasProcesadas -Registro $reg
    return $reg
}

function Read-RegistroJson {
    # Privado: lee y parsea un JSON. Reintenta ante bloqueos transitorios de
    # archivo (antivirus, etc.). Lanza IOException/UnauthorizedAccess si no puede
    # leer, y FormatException si el contenido esta vacio o corrupto.
    param([Parameter(Mandatory)][string]$FullPath)

    $raw = $null
    for ($i = 1; $i -le 3; $i++) {
        try {
            $raw = [System.IO.File]::ReadAllText($FullPath, [System.Text.Encoding]::UTF8)
            break
        } catch [System.IO.IOException] {
            if ($i -eq 3) { throw }
            Start-Sleep -Milliseconds (150 * $i)
        }
    }
    if ([string]::IsNullOrWhiteSpace($raw)) {
        throw [System.FormatException]::new('El archivo esta vacio.')
    }
    try {
        return ($raw | ConvertFrom-Json -ErrorAction Stop)
    } catch {
        throw [System.FormatException]::new("JSON invalido: $($_.Exception.Message)")
    }
}

function Import-FirewallRegistro {
    <#
    .SYNOPSIS
        Carga el registro desde un archivo JSON.
        - Archivo ausente: registro vacio.
        - Archivo corrupto/vacio: se intenta restaurar desde "<archivo>.bak"; el
          corrupto se conserva como "<archivo>.corrupt-<fecha>" (nunca se
          sobrescribe a ciegas).
        - Error de E/S (archivo bloqueado, sin permisos): lanza excepcion, para
          no seguir con un registro vacio y pisar el real al guardar.
    .OUTPUTS
        hashtable (registro canonico)
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$Path
    )

    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    if (-not [System.IO.File]::Exists($full)) { return (New-RegistroVacio) }

    try {
        return (Convert-DatosARegistro (Read-RegistroJson -FullPath $full))
    } catch {
        if ($_.Exception -is [System.IO.IOException] -or $_.Exception -is [System.UnauthorizedAccessException]) { throw }
        Write-Warning "El registro '$Path' esta danado: $($_.Exception.Message)"
    }

    # Conservar el archivo danado para diagnostico.
    try {
        $aparte = '{0}.corrupt-{1:yyyyMMddHHmmss}' -f $full, (Get-Date)
        [System.IO.File]::Move($full, $aparte)
        Write-Warning "Se conservo el archivo danado como '$aparte'."
    } catch {
        Write-Warning "No se pudo apartar el archivo danado: $($_.Exception.Message)"
    }

    $bak = "$full.bak"
    if ([System.IO.File]::Exists($bak)) {
        try {
            $reg = Convert-DatosARegistro (Read-RegistroJson -FullPath $bak)
            Write-Warning "Registro restaurado desde la copia de seguridad '$bak'."
            return $reg
        } catch {
            Write-Warning "La copia de seguridad tambien es invalida: $($_.Exception.Message)"
        }
    }
    Write-Warning 'Se inicia con un registro vacio. Un nuevo escaneo re-adoptara las reglas existentes del firewall.'
    return (New-RegistroVacio)
}

function Save-FirewallRegistro {
    <#
    .SYNOPSIS
        Guarda el registro como JSON de forma ATOMICA: escribe un temporal en la
        misma carpeta (con flush a disco) y lo intercambia con File.Replace,
        dejando la version anterior en "<archivo>.bak". Si el proceso se
        interrumpe, el archivo original nunca queda a medio escribir.
        Soporta -WhatIf (no escribe en dry-run).
    .OUTPUTS
        bool  ($true si se guardo o se omitio por -WhatIf; $false ante error)
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][hashtable]$Registro,
        [Parameter(Mandatory)][string]$Path
    )
    if (-not $PSCmdlet.ShouldProcess($Path, 'Guardar registro')) { return $true }

    $tmp = $null
    try {
        $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        $dir  = [System.IO.Path]::GetDirectoryName($full)
        if ($dir -and -not [System.IO.Directory]::Exists($dir)) {
            [void][System.IO.Directory]::CreateDirectory($dir)
        }

        $reglas = @(foreach ($r in $Registro.ReglasCreadas) {
                [ordered]@{
                    Id            = [string]$r.Id
                    NombreRegla   = [string]$r.NombreRegla
                    RutaEXE       = [string]$r.RutaEXE
                    CarpetaJuego  = [string]$r.CarpetaJuego
                    FechaCreacion = [string]$r.FechaCreacion
                    Legado        = [bool]$r.Legado
                }
            })
        $data = [ordered]@{
            Fecha              = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
            RutasBase          = @($Registro.RutasBase)
            RutaActiva         = [string]$Registro.RutaActiva
            CarpetasProcesadas = @($Registro.CarpetasProcesadas | Sort-Object)
            ReglasCreadas      = $reglas
        }
        $json  = $data | ConvertTo-Json -Depth 6
        $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($json)

        $tmp = '{0}.{1}.tmp' -f $full, $PID
        $fs = New-Object System.IO.FileStream($tmp, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try {
            $fs.Write($bytes, 0, $bytes.Length)
            $fs.Flush($true)          # forzar a disco antes del intercambio
        } finally { $fs.Dispose() }

        $bak = "$full.bak"
        for ($i = 1; $i -le 5; $i++) {
            try {
                if ([System.IO.File]::Exists($full)) {
                    [System.IO.File]::Replace($tmp, $full, $bak)
                } else {
                    [System.IO.File]::Move($tmp, $full)
                }
                break
            } catch {
                if ($i -eq 5) { throw }
                Start-Sleep -Milliseconds (100 * $i)   # bloqueo transitorio (AV/indexador)
            }
        }
        return $true
    } catch {
        Write-Warning "No se pudo guardar el registro '$Path': $($_.Exception.Message)"
        if ($tmp -and [System.IO.File]::Exists($tmp)) {
            try { [System.IO.File]::Delete($tmp) } catch { }
        }
        return $false
    }
}

function Test-CarpetaProcesada {
    <#
    .SYNOPSIS
        Verdadero si la carpeta figura en CarpetasProcesadas (O(1), insensible a
        mayusculas y al separador final).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][string]$CarpetaPath,
        [Parameter(Mandatory)][hashtable]$Registro
    )
    $n = Get-NormalizedPath $CarpetaPath
    if (-not $n) { return $false }
    return $Registro.CarpetasProcesadas.Contains($n)
}

function Add-CarpetaProcesada {
    <#
    .SYNOPSIS
        Agrega la carpeta a CarpetasProcesadas si aun no estaba.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$CarpetaPath,
        [Parameter(Mandatory)][hashtable]$Registro
    )
    $n = Get-NormalizedPath $CarpetaPath
    if ($n) { [void]$Registro.CarpetasProcesadas.Add($n) }
}

function Sync-CarpetasProcesadas {
    <#
    .SYNOPSIS
        Recalcula CarpetasProcesadas a partir de ReglasCreadas: una carpeta de
        juego esta "procesada" si y solo si conserva al menos una regla
        registrada. Llamar tras cualquier alta/baja de reglas.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Registro
    )
    $set = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($r in $Registro.ReglasCreadas) {
        $n = Get-NormalizedPath ([string]$r.CarpetaJuego)
        if ($n) { [void]$set.Add($n) }
    }
    $Registro.CarpetasProcesadas = $set
}

function Add-ReglaRegistro {
    <#
    .SYNOPSIS
        Agrega (o reemplaza, si ya existe el mismo Id) una entrada en ReglasCreadas.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Registro,
        [Parameter(Mandatory)][hashtable]$Entrada
    )
    $lista = $Registro.ReglasCreadas
    for ($i = 0; $i -lt $lista.Count; $i++) {
        if ($lista[$i].Id -eq $Entrada.Id) { $lista[$i] = $Entrada; return }
    }
    $lista.Add($Entrada)
}

function Remove-ReglasRegistro {
    <#
    .SYNOPSIS
        Quita de ReglasCreadas las entradas con los Id indicados y resincroniza
        CarpetasProcesadas. Devuelve cuantas entradas se quitaron.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)][hashtable]$Registro,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Id
    )
    $quitar = [System.Collections.Generic.HashSet[string]]::new([string[]]@($Id), [System.StringComparer]::OrdinalIgnoreCase)
    $quedan = [System.Collections.Generic.List[hashtable]]::new()
    $n = 0
    foreach ($r in $Registro.ReglasCreadas) {
        if ($quitar.Contains([string]$r.Id)) { $n++ } else { $quedan.Add($r) }
    }
    $Registro.ReglasCreadas = $quedan
    Sync-CarpetasProcesadas -Registro $Registro
    return $n
}

function Add-RutaBaseRegistro {
    <#
    .SYNOPSIS
        Agrega una ruta base validandola (debe ser una carpeta existente, no
        protegida y no duplicada).
    .OUTPUTS
        string: 'Agregada' | 'Existe' | 'Invalida' | 'Protegida'
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][hashtable]$Registro,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Path
    )
    $entrada = Get-NormalizedPath $Path
    if (-not $entrada) { return 'Invalida' }

    $completa = $null
    try {
        if (Test-Path -LiteralPath $entrada -PathType Container) {
            $completa = Get-NormalizedPath (Resolve-Path -LiteralPath $entrada -ErrorAction Stop).ProviderPath
        }
    } catch { $completa = $null }
    if (-not $completa) { return 'Invalida' }

    if (Test-RutaProtegida $completa) { return 'Protegida' }
    foreach ($r in $Registro.RutasBase) { if (Test-SamePath $r $completa) { return 'Existe' } }

    $Registro.RutasBase.Add($completa)
    return 'Agregada'
}

function Remove-RutaBaseRegistro {
    <#
    .SYNOPSIS
        Quita una ruta base. Devuelve $true si existia.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][hashtable]$Registro,
        [Parameter(Mandatory)][string]$Path
    )
    $nueva = [System.Collections.Generic.List[string]]::new()
    $quitada = $false
    foreach ($r in $Registro.RutasBase) {
        if (Test-SamePath $r $Path) { $quitada = $true } else { $nueva.Add($r) }
    }
    $Registro.RutasBase = $nueva
    return $quitada
}
