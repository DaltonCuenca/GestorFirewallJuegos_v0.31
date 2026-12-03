# ==============================================================================
# Firewall.ps1  -  Reglas de bloqueo de red (Windows Firewall)
# ==============================================================================
# Cada ejecutable tiene un par de reglas (Outbound + Inbound) identificado de
# forma INEQUIVOCA por su propiedad -Name (unica en el firewall):
#       "GB-<hash12 de la ruta del exe>-OUT"   /   "...-IN"
# El DisplayName sigue siendo legible e incluye un sufijo corto del hash:
#       "GAME_BLOCK - <Juego> - <exe> [a1b2c3]"   /   "... (IN)"
# Asi dos juegos con el mismo nombre de carpeta o de .exe nunca colisionan, y
# eliminar una regla nunca arrastra a la de otro juego.
#
# Registros heredados de v0.3 (sin Id; reglas con Name aleatorio) se marcan
# Legado = $true: se localizan por DisplayName como alternativa y se migran al
# esquema nuevo cuando se reparan (Repair-ReglaBloqueoFirewall).
#
# Soporta -WhatIf via ShouldProcess (la UI lo usa como cinturon de seguridad del
# modo simulacion / dry-run).

#------------------------------------------------------------------------------
# Identidad y nombres
#------------------------------------------------------------------------------

function Get-IdRegla {
    <#
    .SYNOPSIS
        Identificador estable del par de reglas de un ejecutable: "GB-" + hash de
        la ruta completa (insensible a mayusculas).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$RutaEXE
    )
    $h = Get-HashRuta -Path $RutaEXE -Length 12
    if (-not $h) { throw 'RutaEXE vacia: no se puede calcular el Id de la regla.' }
    return "GB-$h"
}

function Get-NombreRegla {
    <#
    .SYNOPSIS
        Construye el DisplayName de la regla Outbound:
        "<Prefijo> - <Juego> - <EXE> [<sufijo del Id>]". La regla Inbound agrega
        " (IN)". Con -Id el nombre es unico por ejecutable y sigue siendo legible.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$Prefijo,
        [Parameter(Mandatory)][string]$NombreJuego,
        [Parameter(Mandatory)][string]$NombreEXE,
        [string]$Id
    )
    $nombre = "$Prefijo - $NombreJuego - $NombreEXE"
    if ($Id) {
        $sufijo = if ($Id.Length -gt 6) { $Id.Substring($Id.Length - 6) } else { $Id }
        $nombre += (' [{0}]' -f $sufijo)
    }
    return $nombre
}

function Get-DescripcionRegla {
    # Privado.
    param([string]$NombreJuego, [string]$NombreEXE)
    return "Bloqueo automatico de red para $NombreJuego ($NombreEXE)"
}

#------------------------------------------------------------------------------
# Cache de reglas existentes
#------------------------------------------------------------------------------

function New-CacheReglas {
    # Privado.
    param([bool]$Disponible = $true)
    return [pscustomobject]@{
        Disponible = $Disponible
        PorNombre  = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
        PorDisplay = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
    }
}

function ConvertTo-ReglaLigera {
    # Privado: copia liviana de una regla del firewall (no retener objetos CIM).
    param($Regla)
    return [pscustomobject]@{
        Name        = [string]$Regla.Name
        DisplayName = [string]$Regla.DisplayName
        Enabled     = [string]$Regla.Enabled
        Direction   = [string]$Regla.Direction
        Action      = [string]$Regla.Action
    }
}

function Add-ReglaACache {
    # Privado.
    param($Cache, $Regla)
    $Cache.PorNombre[$Regla.Name] = $Regla
    if ($Regla.DisplayName -and -not $Cache.PorDisplay.ContainsKey($Regla.DisplayName)) {
        $Cache.PorDisplay[$Regla.DisplayName] = $Regla
    }
}

function Remove-ReglaDeCache {
    # Privado.
    param($Cache, [string]$Name)
    $r = $null
    if ($Cache.PorNombre.TryGetValue($Name, [ref]$r)) {
        [void]$Cache.PorNombre.Remove($Name)
        $d = $null
        if ($r.DisplayName -and $Cache.PorDisplay.TryGetValue($r.DisplayName, [ref]$d) -and $d.Name -eq $Name) {
            [void]$Cache.PorDisplay.Remove($r.DisplayName)
        }
    }
}

function Get-ReglaDeCache {
    # Privado: busca por Name; si no, (opcional) por DisplayName.
    param($Cache, [string]$Name, [string]$DisplayName)
    $r = $null
    if ($Name -and $Cache.PorNombre.TryGetValue($Name, [ref]$r)) { return $r }
    if ($DisplayName -and $Cache.PorDisplay.TryGetValue($DisplayName, [ref]$r)) { return $r }
    return $null
}

function Get-ReglasPorFiltro {
    # Privado: consulta filtrada en el firewall. "Sin resultados" no es error;
    # cualquier otro fallo (permisos, servicio caido) se propaga.
    param([hashtable]$Filtro)
    try {
        Get-NetFirewallRule @Filtro -ErrorAction Stop
    } catch {
        if ($_.CategoryInfo.Category -eq 'ObjectNotFound' -or $_.FullyQualifiedErrorId -like 'CmdletizationQuery_NotFound*') { return }
        throw
    }
}

function Get-ReglasFirewallExistentes {
    <#
    .SYNOPSIS
        Consulta el firewall UNA vez (solo las reglas del gestor: Name 'GB-*' o
        DisplayName que empiece por el prefijo) y devuelve un cache indexado por
        Name y por DisplayName para consultas O(1).
        Si la consulta falla, Disponible = $false: quien llame NO debe tratar
        las reglas como "faltantes" (podria borrar registros validos).
    .PARAMETER Prefijo
        Prefijo del DisplayName (texto literal, sin comodines).
    .OUTPUTS
        PSCustomObject { Disponible, PorNombre, PorDisplay }
    #>
    [CmdletBinding()]
    [OutputType([psobject])]
    param(
        [string]$Prefijo = 'GAME_BLOCK'
    )
    $cache = New-CacheReglas
    try {
        $filtros = @(
            @{ Name = 'GB-*' },
            @{ DisplayName = ([System.Management.Automation.WildcardPattern]::Escape($Prefijo) + '*') }
        )
        foreach ($f in $filtros) {
            foreach ($r in @(Get-ReglasPorFiltro -Filtro $f)) {
                Add-ReglaACache -Cache $cache -Regla (ConvertTo-ReglaLigera $r)
            }
        }
    } catch {
        Write-Warning "No se pudieron enumerar las reglas del firewall: $($_.Exception.Message)"
        $cache.Disponible = $false
    }
    return $cache
}

#------------------------------------------------------------------------------
# Estado de un par de reglas
#------------------------------------------------------------------------------

function Test-ReglaValida {
    # Privado: regla activa y de tipo Block.
    param($Regla)
    return [bool]($Regla -and $Regla.Enabled -eq 'True' -and $Regla.Action -eq 'Block')
}

function Get-EstadoParReglas {
    <#
    .SYNOPSIS
        Evalua el par OUT/IN de una entrada del registro contra el cache.
        Estado: OK | INCOMPLETA (falta una direccion) | AUSENTE (faltan ambas) |
                ALTERADA (existen pero deshabilitadas o con accion distinta de Block).
        Para entradas Legado tambien busca por DisplayName.
    .OUTPUTS
        PSCustomObject { Estado, Out, In }
    #>
    [CmdletBinding()]
    [OutputType([psobject])]
    param(
        [Parameter(Mandatory)][hashtable]$Entrada,
        [Parameter(Mandatory)]$Cache
    )
    $dnOut = $null; $dnIn = $null
    if ($Entrada.Legado) {
        $dnOut = [string]$Entrada.NombreRegla
        $dnIn  = "$($Entrada.NombreRegla) (IN)"
    }
    $out = Get-ReglaDeCache -Cache $Cache -Name "$($Entrada.Id)-OUT" -DisplayName $dnOut
    $in  = Get-ReglaDeCache -Cache $Cache -Name "$($Entrada.Id)-IN"  -DisplayName $dnIn

    $estado =
        if (-not $out -and -not $in)                          { 'AUSENTE' }
        elseif (-not $out -or -not $in)                       { 'INCOMPLETA' }
        elseif ((Test-ReglaValida $out) -and (Test-ReglaValida $in)) { 'OK' }
        else                                                  { 'ALTERADA' }

    return [pscustomobject]@{ Estado = $estado; Out = $out; In = $in }
}

function Get-ReglasSinRegistro {
    <#
    .SYNOPSIS
        Reglas del firewall con la marca del gestor que NINGUNA entrada del
        registro reclama (p. ej. registro perdido, o restos de otro escaneo).
    .OUTPUTS
        PSCustomObject[] { Name, DisplayName, Enabled, Direction, Action }
    #>
    [CmdletBinding()]
    [OutputType([psobject[]])]
    param(
        [Parameter(Mandatory)][hashtable]$Registro,
        [Parameter(Mandatory)]$Cache
    )
    $nombres  = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $displays = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($e in $Registro.ReglasCreadas) {
        [void]$nombres.Add("$($e.Id)-OUT")
        [void]$nombres.Add("$($e.Id)-IN")
        if ($e.Legado) {
            [void]$displays.Add([string]$e.NombreRegla)
            [void]$displays.Add("$($e.NombreRegla) (IN)")
        }
    }
    $res = [System.Collections.Generic.List[object]]::new()
    foreach ($r in $Cache.PorNombre.Values) {
        if (-not $nombres.Contains($r.Name) -and -not $displays.Contains($r.DisplayName)) { $res.Add($r) }
    }
    return $res.ToArray()
}

#------------------------------------------------------------------------------
# Crear / reparar / eliminar
#------------------------------------------------------------------------------

function Get-ReglaVivo {
    # Privado: consulta puntual (sin cache) por Name.
    param([string]$Name)
    $r = Get-NetFirewallRule -Name $Name -ErrorAction SilentlyContinue
    if ($r) { return (ConvertTo-ReglaLigera @($r)[0]) }
    return $null
}

function New-ReglaBloqueoFirewall {
    <#
    .SYNOPSIS
        Crea las reglas de bloqueo (Outbound + Inbound) de un ejecutable que
        todavia no existan. Idempotente: no duplica ni toca las existentes salvo
        que se use -RepararAlteradas (las vuelve a habilitar y a Block).
        Si algo falla, revierte SOLO lo creado en esta llamada (no deja un
        Outbound sin su Inbound). Se niega a actuar sobre rutas de Windows.
    .OUTPUTS
        bool  ($true si el par quedo completo o en -WhatIf; $false ante error)
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][string]$RutaEXE,
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)][string]$NombreRegla,
        [string]$Descripcion = '',
        $Cache,
        [switch]$RepararAlteradas
    )
    if (Test-RutaProtegida $RutaEXE) {
        Write-Warning "Ruta protegida (Windows), no se crean reglas: '$RutaEXE'"
        return $false
    }
    if (-not $PSCmdlet.ShouldProcess($NombreRegla, 'Crear/reparar reglas de bloqueo (Outbound + Inbound)')) {
        return $true
    }

    $pares = @(
        @{ Sufijo = 'OUT'; Direccion = 'Outbound'; Display = $NombreRegla },
        @{ Sufijo = 'IN';  Direccion = 'Inbound';  Display = "$NombreRegla (IN)" }
    )
    $creadas = [System.Collections.Generic.List[string]]::new()
    try {
        foreach ($p in $pares) {
            $name = "$Id-$($p.Sufijo)"
            $existente = if ($Cache) { Get-ReglaDeCache -Cache $Cache -Name $name } else { Get-ReglaVivo -Name $name }

            if ($existente) {
                if ($RepararAlteradas -and -not (Test-ReglaValida $existente)) {
                    Set-NetFirewallRule -Name $name -Enabled True -Action Block -ErrorAction Stop
                    $existente.Enabled = 'True'
                    $existente.Action  = 'Block'
                }
                continue
            }

            New-NetFirewallRule -Name $name -DisplayName $p.Display -Description $Descripcion `
                -Direction $p.Direccion -Program $RutaEXE -Action Block -Enabled True -ErrorAction Stop | Out-Null
            $creadas.Add($name)
            if ($Cache) {
                Add-ReglaACache -Cache $Cache -Regla ([pscustomobject]@{
                        Name = $name; DisplayName = $p.Display; Enabled = 'True'
                        Direction = $p.Direccion; Action = 'Block'
                    })
            }
        }
        return $true
    } catch {
        Write-Warning "Error al crear reglas '$NombreRegla': $($_.Exception.Message)"
        foreach ($n in $creadas) {
            Remove-NetFirewallRule -Name $n -ErrorAction SilentlyContinue
            if ($Cache) { Remove-ReglaDeCache -Cache $Cache -Name $n }
        }
        return $false
    }
}

function Resolve-NombresReglaLegada {
    # Privado: Name de las reglas heredadas de una entrada, localizadas por
    # DisplayName. Solo se aceptan las cuyo programa coincide con RutaEXE, para
    # no arrastrar la regla de OTRO juego que tuviera el mismo DisplayName.
    param([hashtable]$Entrada)
    $nombres = [System.Collections.Generic.List[string]]::new()
    foreach ($dn in @([string]$Entrada.NombreRegla, "$($Entrada.NombreRegla) (IN)")) {
        $patron = [System.Management.Automation.WildcardPattern]::Escape($dn)
        foreach ($r in @(Get-NetFirewallRule -DisplayName $patron -ErrorAction SilentlyContinue)) {
            $filtro = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $r -ErrorAction SilentlyContinue
            if ($filtro -and (Test-SamePath ([string]$filtro.Program) ([string]$Entrada.RutaEXE))) {
                if (-not $nombres.Contains([string]$r.Name)) { $nombres.Add([string]$r.Name) }
            }
        }
    }
    return $nombres.ToArray()
}

function Remove-ReglaBloqueoFirewall {
    <#
    .SYNOPSIS
        Elimina reglas por su Name (unico), nunca por DisplayName.
        -Entrada : el par OUT/IN de una entrada del registro (y, si es Legado,
                   las reglas heredadas que apunten a su mismo ejecutable).
        -Name    : nombres concretos (p. ej. de Get-ReglasSinRegistro).
        Una regla que ya no existe no es error. Devuelve $false si alguna no se
        pudo eliminar (para que el llamador conserve el registro y reintente).
        Soporta -WhatIf.
    .OUTPUTS
        bool
    #>
    [CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Entrada')]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Entrada')][hashtable]$Entrada,
        [Parameter(Mandatory, ParameterSetName = 'Nombre')][string[]]$Name
    )
    $nombres = [System.Collections.Generic.List[string]]::new()
    if ($PSCmdlet.ParameterSetName -eq 'Entrada') {
        $etiqueta = [string]$Entrada.NombreRegla
        $nombres.Add("$($Entrada.Id)-OUT")
        $nombres.Add("$($Entrada.Id)-IN")
        if ($Entrada.Legado) {
            foreach ($n in @(Resolve-NombresReglaLegada -Entrada $Entrada)) {
                if (-not $nombres.Contains($n)) { $nombres.Add($n) }
            }
        }
    } else {
        $etiqueta = ($Name -join ', ')
        foreach ($n in $Name) { if ($n -and -not $nombres.Contains($n)) { $nombres.Add($n) } }
    }

    if (-not $PSCmdlet.ShouldProcess($etiqueta, 'Eliminar reglas de bloqueo')) { return $true }

    $ok = $true
    foreach ($n in $nombres) {
        try {
            if (Get-NetFirewallRule -Name $n -ErrorAction SilentlyContinue) {
                Remove-NetFirewallRule -Name $n -ErrorAction Stop
            }
        } catch {
            Write-Warning "Error al eliminar la regla '$n': $($_.Exception.Message)"
            $ok = $false
        }
    }
    return $ok
}

function Repair-ReglaBloqueoFirewall {
    <#
    .SYNOPSIS
        Restaura el par de reglas de una entrada del registro: recrea las que
        faltan y vuelve a habilitar/Block las alteradas. Una entrada Legado se
        MIGRA al esquema nuevo (se eliminan las reglas heredadas, se crea el par
        con Name unico y la entrada pasa a Legado = $false con su nuevo
        NombreRegla). Muta -Entrada. Soporta -WhatIf.
    .OUTPUTS
        bool
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][hashtable]$Entrada,
        [Parameter(Mandatory)][string]$Prefijo,
        $Cache
    )
    $juego = Split-Path ([string]$Entrada.CarpetaJuego) -Leaf
    $exe   = Split-Path ([string]$Entrada.RutaEXE) -Leaf
    $desc  = Get-DescripcionRegla -NombreJuego $juego -NombreEXE $exe

    if (-not $PSCmdlet.ShouldProcess([string]$Entrada.NombreRegla, 'Reparar reglas de bloqueo')) { return $true }

    if ($Entrada.Legado) {
        if (-not (Remove-ReglaBloqueoFirewall -Entrada $Entrada)) { return $false }
        $nuevoNombre = Get-NombreRegla -Prefijo $Prefijo -NombreJuego $juego -NombreEXE $exe -Id $Entrada.Id
        if (-not (New-ReglaBloqueoFirewall -RutaEXE $Entrada.RutaEXE -Id $Entrada.Id -NombreRegla $nuevoNombre `
                    -Descripcion $desc -Cache $Cache)) { return $false }
        $Entrada.NombreRegla = $nuevoNombre
        $Entrada.Legado      = $false
        return $true
    }

    return (New-ReglaBloqueoFirewall -RutaEXE $Entrada.RutaEXE -Id $Entrada.Id -NombreRegla $Entrada.NombreRegla `
            -Descripcion $desc -Cache $Cache -RepararAlteradas)
}
