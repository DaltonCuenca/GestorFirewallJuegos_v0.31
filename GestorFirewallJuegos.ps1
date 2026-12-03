#Requires -Version 5.1
<#
.SYNOPSIS
    Gestor de Firewall para Juegos - crea reglas de firewall que bloquean las
    conexiones de red de los ejecutables de juegos.

.DESCRIPTION
    Escanea carpetas base (con limite de profundidad), detecta ejecutables y crea
    pares de reglas de bloqueo (Outbound + Inbound). La logica vive en el modulo
    GestorFirewallCore\; este script es solo la interfaz.

    REQUIERE ADMINISTRADOR: si no se ejecuta elevado, se relanza solo con UAC.

.PARAMETER DryRun
    Modo simulacion: muestra que reglas se crearian/eliminarian sin tocar el
    firewall ni el registro.

.EXAMPLE
    .\GestorFirewallJuegos.ps1

.EXAMPLE
    .\GestorFirewallJuegos.ps1 -DryRun
#>
[CmdletBinding()]
param(
    [switch]$DryRun
)

# UI interactiva: un fallo cosmetico no debe tumbar la sesion.
$ErrorActionPreference = 'Continue'

#==============================================================================
# ELEVACION Y RUTAS
#==============================================================================

function Test-IsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object Security.Principal.WindowsPrincipal($id)
        return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Get-BasePath {
    # Carpeta base del programa, valida tanto como .ps1 como (a futuro) .exe.
    if ($PSScriptRoot)  { return $PSScriptRoot }
    if ($PSCommandPath) { return (Split-Path -Parent $PSCommandPath) }
    try {
        $exe = [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        if ($exe -and ($exe -notmatch '(powershell|powershell_ise|pwsh)\.exe$')) {
            return (Split-Path -Parent $exe)
        }
    } catch { }
    return (Get-Location).Path
}

# --- Requerir administrador (auto-elevacion con UAC) ---
if (-not (Test-IsAdmin)) {
    Write-Host '  [!] Este gestor requiere privilegios de ADMINISTRADOR' -ForegroundColor Yellow
    Write-Host '      (crea y elimina reglas del Firewall de Windows).' -ForegroundColor Yellow
    Write-Host ''
    Write-Host '  Relanzando con elevacion (UAC)...' -ForegroundColor Cyan

    $selfExe   = [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    $esBinario = $PSCommandPath -and ($selfExe -match '\.exe$') -and ($selfExe -notmatch '(powershell|powershell_ise|pwsh)\.exe$')
    try {
        if ($esBinario) {
            # Compilado a .exe: relanzar el propio ejecutable.
            Start-Process -FilePath $selfExe -Verb RunAs -WorkingDirectory (Split-Path -Parent $selfExe) -ErrorAction Stop | Out-Null
        } else {
            if (-not $PSCommandPath) { throw 'Ejecuta el gestor desde su archivo .ps1 (no se puede relanzar desde la consola).' }
            $hostExe = (Get-Process -Id $PID).Path
            if (-not $hostExe) { $hostExe = 'powershell.exe' }
            $argLine = '-NoProfile -ExecutionPolicy Bypass -File "{0}"' -f $PSCommandPath
            if ($DryRun) { $argLine += ' -DryRun' }
            # Una consola elevada arranca en System32: fijar la carpeta de trabajo.
            Start-Process -FilePath $hostExe -ArgumentList $argLine -Verb RunAs -WorkingDirectory (Split-Path -Parent $PSCommandPath) -ErrorAction Stop | Out-Null
        }
    } catch {
        Write-Host ''
        Write-Host "  [X] No se pudo elevar: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host '  Abri PowerShell como administrador y volve a ejecutar el script.' -ForegroundColor Gray
        Read-Host '  Presiona Enter para salir' | Out-Null
    }
    exit
}

# --- Cargar modulo ---
$basePath   = Get-BasePath
$modulePath = Join-Path $basePath 'GestorFirewallCore\GestorFirewallCore.psd1'
if (-not (Test-Path -LiteralPath $modulePath)) {
    Write-Host "  [X] No se encuentra el modulo en '$modulePath'." -ForegroundColor Red
    Read-Host '  Presiona Enter para salir' | Out-Null
    exit 1
}
try {
    Import-Module $modulePath -Force -ErrorAction Stop
} catch {
    Write-Host "  [X] No se pudo cargar el modulo: $($_.Exception.Message)" -ForegroundColor Red
    Read-Host '  Presiona Enter para salir' | Out-Null
    exit 1
}

#==============================================================================
# CONFIGURACION / ESTADO
#==============================================================================
$script:DryRun        = [bool]$DryRun
$script:PrefijoRegla  = 'GAME_BLOCK'
$script:MaxDepth      = 3
$script:RegistroPath  = Join-Path $basePath 'firewall_registro.json'
$script:RutaActiva    = ''
$script:Omitidas      = 0

#==============================================================================
# HELPERS DE UI
#==============================================================================

function Read-Opcion {
    param([string]$Prompt)
    return ('' + (Read-Host $Prompt)).Trim()
}

function Read-IndiceValido {
    # Devuelve indice 0-based valido, o -1 si la entrada no es un numero en rango.
    param([string]$Prompt, [int]$Max)
    $r = ('' + (Read-Host $Prompt)).Trim()
    $n = 0
    if ([int]::TryParse($r, [ref]$n) -and $n -ge 1 -and $n -le $Max) { return $n - 1 }
    return -1
}

function Wait-Enter {
    Read-Host '  Presiona Enter para continuar' | Out-Null
}

function Test-Confirmacion {
    param([string]$Prompt)
    return ((Read-Opcion $Prompt) -match '^[SsYy]$')
}

function ConvertFrom-Seleccion {
    # "1,3,5-7" -> indices 0-based unicos y en rango.
    param([string]$Texto, [int]$Max)
    $set = [System.Collections.Generic.SortedSet[int]]::new()
    foreach ($tok in ('' + $Texto).Split(',')) {
        $t = $tok.Trim()
        if (-not $t) { continue }
        $a = 0; $b = 0
        if ($t -match '^(\d+)\s*-\s*(\d+)$') {
            if ([int]::TryParse($Matches[1], [ref]$a) -and [int]::TryParse($Matches[2], [ref]$b)) {
                if ($a -gt $b) { $tmp = $a; $a = $b; $b = $tmp }
                $a = [Math]::Max($a, 1); $b = [Math]::Min($b, $Max)
                for ($n = $a; $n -le $b; $n++) { [void]$set.Add($n - 1) }
            }
        } elseif ([int]::TryParse($t, [ref]$a)) {
            if ($a -ge 1 -and $a -le $Max) { [void]$set.Add($a - 1) }
        }
    }
    return @($set)
}

function Save-Registro {
    # Guarda el registro (en dry-run no escribe) y avisa si falla.
    param($Registro)
    $ok = Save-FirewallRegistro -Registro $Registro -Path $script:RegistroPath -WhatIf:$script:DryRun
    if (-not $ok) {
        Write-Host '  [X] No se pudo guardar el registro. Las reglas del firewall NO se pierden:' -ForegroundColor Red
        Write-Host '      un nuevo escaneo las volvera a adoptar.' -ForegroundColor Yellow
    }
    return $ok
}

function Show-Banner {
    Clear-Host
    Write-Host ''
    Write-Host '  +===================================================================+' -ForegroundColor Cyan
    if ($script:DryRun) {
        Write-Host '  |        GESTOR DE FIREWALL PARA JUEGOS - v0.31  [SIMULACION]         |' -ForegroundColor Yellow
    } else {
        Write-Host '  |        GESTOR DE FIREWALL PARA JUEGOS - v0.31                       |' -ForegroundColor Cyan
    }
    Write-Host '  |        Bloqueo Automatico de Conexiones de Red                    |' -ForegroundColor Cyan
    Write-Host '  +===================================================================+' -ForegroundColor Cyan
    Write-Host ''
    Write-Host '  [ >] Ruta activa:  ' -NoNewline -ForegroundColor Yellow
    if ($script:RutaActiva) {
        Write-Host $script:RutaActiva -ForegroundColor White
    } else {
        Write-Host '(ninguna - agrega una en la opcion 7)' -ForegroundColor DarkGray
    }
    Write-Host ''
}

function Show-Menu {
    param($Registro)
    Show-Banner
    Write-Host '  +-------------------------------------------------------------------+' -ForegroundColor Gray
    Write-Host '  | MENU PRINCIPAL                                                    |' -ForegroundColor Gray
    Write-Host '  +-------------------------------------------------------------------+' -ForegroundColor Gray
    Write-Host '  |  [1] Escanear ruta activa                                         |' -ForegroundColor Green
    Write-Host '  |  [2] Escaneo GLOBAL (todas las rutas guardadas)                   |' -ForegroundColor Green
    Write-Host '  |  [3] Ver reglas creadas                                           |' -ForegroundColor Cyan
    Write-Host '  |  [4] Diagnosticar: reparar / limpiar reglas huerfanas             |' -ForegroundColor Yellow
    Write-Host '  |  [5] Eliminar reglas especificas                                  |' -ForegroundColor Magenta
    Write-Host '  |  [6] Eliminar TODAS las reglas                                    |' -ForegroundColor Red
    Write-Host '  |  [7] Administrar rutas de juegos                                  |' -ForegroundColor Blue
    Write-Host '  |  [8] Re-escanear TODO (detecta .exe nuevos en juegos procesados)  |' -ForegroundColor Green
    Write-Host '  |  [D] Toggle Modo Dry Run (Simulacion)                             |' -ForegroundColor DarkGray
    Write-Host '  |  [0] Salir                                                        |' -ForegroundColor Red
    Write-Host '  +-------------------------------------------------------------------+' -ForegroundColor Gray
    Write-Host ''
    Write-Host "  [i] Reglas: $($Registro.ReglasCreadas.Count) | Rutas: $($Registro.RutasBase.Count) | Procesadas: $($Registro.CarpetasProcesadas.Count)" -ForegroundColor DarkGray
    Write-Host ''
    return Read-Opcion '  Selecciona una opcion'
}

#==============================================================================
# ESCANEO + CREACION DE REGLAS
#==============================================================================

function Invoke-EscanearCarpetas {
    param([string[]]$RutasBase, $Registro, [switch]$Reescanear)
    Write-Host '  [ >] Escaneando carpetas de juegos...' -ForegroundColor Cyan
    Write-Host "  [i] Profundidad maxima: $script:MaxDepth niveles" -ForegroundColor Gray
    if ($Reescanear) {
        Write-Host '  [i] Re-escaneo completo: tambien se revisan los juegos ya procesados.' -ForegroundColor Gray
    }
    Write-Host ''

    $script:Omitidas = 0
    $onFound   = { param($j) Write-Host "      [+] Encontrado: $($j.NombreJuego) ($($j.NumEXEs) exe)" -ForegroundColor White }
    $onOmitida = { param($p) $script:Omitidas++ }

    # Los juegos ya procesados se saltan SIN recorrerlos en disco (salvo re-escaneo).
    $omitir = if ($Reescanear) { $null } else { $Registro.CarpetasProcesadas }
    $juegos = @(Find-JuegosConEjecutables -RutasBase $RutasBase -MaxDepth $script:MaxDepth `
            -CarpetasOmitir $omitir -OnFound $onFound -OnOmitida $onOmitida)

    Write-Host ''
    Write-Host "  [OK] Escaneo completado: $($juegos.Count) juegos con ejecutables" -ForegroundColor Green
    if ($script:Omitidas -gt 0) {
        Write-Host "  [i] Omitidos (ya procesados, no se recorrieron): $script:Omitidas" -ForegroundColor Yellow
    }
    return $juegos
}

function Invoke-CrearReglas {
    # Devuelve el numero de entradas nuevas o adoptadas en el registro.
    param([array]$Juegos, $Registro)
    $c = @{ Nuevas = 0; Adoptadas = 0; Existentes = 0; Protegidas = 0; Errores = 0 }

    Write-Host ''
    Write-Host '  +===================================================================+' -ForegroundColor Cyan
    if ($script:DryRun) {
        Write-Host '  | CREANDO REGLAS (MODO SIMULACION)                                  |' -ForegroundColor Yellow
    } else {
        Write-Host '  | CREANDO REGLAS DE FIREWALL                                        |' -ForegroundColor Cyan
    }
    Write-Host '  +===================================================================+' -ForegroundColor Cyan
    Write-Host ''

    # Una sola consulta al firewall. Si falla, abortar: sin ella no se puede saber
    # que reglas existen y se duplicaria o se perderia el rastro de reglas.
    $cache = Get-ReglasFirewallExistentes -Prefijo $script:PrefijoRegla
    if (-not $cache.Disponible) {
        Write-Host '  [X] No se pudo consultar el firewall; se cancela para no duplicar reglas.' -ForegroundColor Red
        return 0
    }

    $idsRegistrados = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($e in $Registro.ReglasCreadas) { [void]$idsRegistrados.Add([string]$e.Id) }

    foreach ($item in @($Juegos)) {
        Write-Host "  [ >] Procesando: $($item.NombreJuego)" -ForegroundColor Cyan

        foreach ($exe in @($item.EXEs)) {
            if (Test-RutaProtegida $exe.FullName) {
                Write-Host "      [!] Ruta de Windows, omitido: $($exe.Name)" -ForegroundColor Yellow
                $c.Protegidas++
                continue
            }

            $id = Get-IdRegla -RutaEXE $exe.FullName
            if ($idsRegistrados.Contains($id)) {
                Write-Host "      [i] Ya registrada: $($exe.Name)" -ForegroundColor DarkGray
                $c.Existentes++
                continue
            }

            $nombreRegla = Get-NombreRegla -Prefijo $script:PrefijoRegla -NombreJuego $item.NombreJuego -NombreEXE $exe.Name -Id $id
            $entrada = New-EntradaRegla -Id $id -NombreRegla $nombreRegla -RutaEXE $exe.FullName -CarpetaJuego $item.CarpetaJuego
            $par = Get-EstadoParReglas -Entrada $entrada -Cache $cache

            # El par ya existe en el firewall pero no en el registro (registro
            # perdido/restaurado): adoptarlo en vez de ignorarlo.
            if ($par.Estado -in 'OK', 'ALTERADA') {
                if ($script:DryRun) {
                    Write-Host "      [DRY RUN] Se adoptaria regla existente: $($exe.Name)" -ForegroundColor DarkYellow
                } else {
                    Add-ReglaRegistro -Registro $Registro -Entrada $entrada
                    [void]$idsRegistrados.Add($id)
                    Write-Host "      [i] Regla existente adoptada en el registro: $($exe.Name)" -ForegroundColor DarkGray
                }
                $c.Adoptadas++
                continue
            }

            if ($script:DryRun) {
                Write-Host "      [DRY RUN] Se crearia regla: $($exe.Name)" -ForegroundColor DarkYellow
                $c.Nuevas++
                continue
            }

            $desc = "Bloqueo automatico de red para $($item.NombreJuego) ($($exe.Name))"
            if (New-ReglaBloqueoFirewall -RutaEXE $exe.FullName -Id $id -NombreRegla $nombreRegla `
                    -Descripcion $desc -Cache $cache -WhatIf:$script:DryRun) {
                Add-ReglaRegistro -Registro $Registro -Entrada $entrada
                [void]$idsRegistrados.Add($id)
                Write-Host "      [+] Regla creada: $($exe.Name)" -ForegroundColor Green
                $c.Nuevas++
            } else {
                $c.Errores++
            }
        }
        Write-Host ''
    }

    # "Procesada" se deriva de las reglas registradas (nunca queda desincronizada).
    if (-not $script:DryRun) { Sync-CarpetasProcesadas -Registro $Registro }

    Write-Host '  +===================================================================+' -ForegroundColor Green
    Write-Host '  | RESUMEN                                                           |' -ForegroundColor Green
    Write-Host '  +===================================================================+' -ForegroundColor Green
    Write-Host "  | Nuevas reglas:  $($c.Nuevas)" -ForegroundColor White
    Write-Host "  | Adoptadas:      $($c.Adoptadas)" -ForegroundColor White
    Write-Host "  | Ya registradas: $($c.Existentes)" -ForegroundColor White
    if ($c.Protegidas -gt 0) { Write-Host "  | Omitidas (Windows): $($c.Protegidas)" -ForegroundColor Yellow }
    if ($c.Errores -gt 0)    { Write-Host "  | Errores:        $($c.Errores)" -ForegroundColor Yellow }
    Write-Host '  +===================================================================+' -ForegroundColor Green
    return ($c.Nuevas + $c.Adoptadas)
}

function Execute-EscanearYCrear {
    param($Registro, [switch]$Global, [switch]$Reescanear)
    Show-Banner

    if ($Global -or $Reescanear) {
        $rutas = @($Registro.RutasBase)
        if ($rutas.Count -eq 0) {
            Write-Host '  [i] Agrega rutas primero (opcion 7).' -ForegroundColor Yellow
            Wait-Enter; return
        }
    } else {
        if (-not $script:RutaActiva -or -not (Test-Path -LiteralPath $script:RutaActiva -PathType Container)) {
            Write-Host '  [X] No hay una ruta activa valida. Agrega o selecciona una en la opcion 7.' -ForegroundColor Red
            Wait-Enter; return
        }
        $rutas = @($script:RutaActiva)
    }

    $juegos = @(Invoke-EscanearCarpetas -RutasBase $rutas -Registro $Registro -Reescanear:$Reescanear)
    if ($juegos.Count -eq 0) {
        Write-Host '  [!] Sin juegos nuevos con ejecutables en la(s) ruta(s).' -ForegroundColor Yellow
        if ($script:Omitidas -gt 0) {
            Write-Host '      Para detectar .exe nuevos dentro de juegos ya procesados usa la opcion 8.' -ForegroundColor Gray
        }
        Wait-Enter; return
    }

    $cambios = Invoke-CrearReglas -Juegos $juegos -Registro $Registro
    if ($cambios -gt 0 -and -not $script:DryRun) {
        [void](Save-Registro -Registro $Registro)
    }
    Wait-Enter
}

#==============================================================================
# VER / DIAGNOSTICAR
#==============================================================================

function Execute-VerReglas {
    param($Registro)
    Show-Banner
    if ($Registro.ReglasCreadas.Count -eq 0) {
        Write-Host '  [i] Sin reglas registradas.' -ForegroundColor Yellow
        Wait-Enter; return
    }

    Write-Host '  +===================================================================+' -ForegroundColor Cyan
    Write-Host '  | REGLAS REGISTRADAS                                                |' -ForegroundColor Cyan
    Write-Host '  +===================================================================+' -ForegroundColor Cyan
    Write-Host ''

    $cache = Get-ReglasFirewallExistentes -Prefijo $script:PrefijoRegla
    if (-not $cache.Disponible) {
        Write-Host '  [!] No se pudo consultar el firewall: el estado se muestra como [?].' -ForegroundColor Yellow
        Write-Host ''
    }

    $grupos = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[object]]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($regla in $Registro.ReglasCreadas) {
        $k = [string]$regla.CarpetaJuego
        if (-not $grupos.ContainsKey($k)) { $grupos[$k] = [System.Collections.Generic.List[object]]::new() }
        $grupos[$k].Add($regla)
    }

    foreach ($carpeta in @($grupos.Keys | Sort-Object)) {
        $reglas = $grupos[$carpeta]
        Write-Host "  [+] $(Split-Path $carpeta -Leaf) ($($reglas.Count))  " -ForegroundColor White -NoNewline
        Write-Host $carpeta -ForegroundColor DarkGray
        foreach ($regla in $reglas) {
            if ($cache.Disponible) {
                $estadoPar = (Get-EstadoParReglas -Entrada $regla -Cache $cache).Estado
            } else {
                $estadoPar = '?'
            }
            switch ($estadoPar) {
                'OK'         { $color = 'Green';  $txt = '[ACTIVA]' }
                'INCOMPLETA' { $color = 'Yellow'; $txt = '[INCOMPLETA - falta OUT o IN]' }
                'ALTERADA'   { $color = 'Yellow'; $txt = '[ALTERADA - deshabilitada o no Block]' }
                'AUSENTE'    { $color = 'Red';    $txt = '[FALTA]' }
                default      { $color = 'Gray';   $txt = '[?]' }
            }
            Write-Host "      - $(Split-Path $regla.RutaEXE -Leaf)  $txt" -ForegroundColor $color
        }
    }
    Wait-Enter
}

function Get-DiagnosticoReglas {
    # Clasifica cada entrada del registro. Devuelve objetos { Entrada, Clase }.
    #   OK | ARCHIVO_ELIMINADO | UNIDAD_NO_DISPONIBLE | REGLA_BORRADA |
    #   REGLA_INCOMPLETA | REGLA_ALTERADA
    param($Registro, $Cache)
    $items = [System.Collections.Generic.List[object]]::new()
    foreach ($e in $Registro.ReglasCreadas) {
        $par = Get-EstadoParReglas -Entrada $e -Cache $Cache
        $clase = 'OK'
        if (-not (Test-Path -LiteralPath $e.RutaEXE -PathType Leaf)) {
            # Unidad desconectada (disco externo, red) NO es "archivo eliminado":
            # limpiar en ese caso borraria reglas validas.
            $raiz = [System.IO.Path]::GetPathRoot([string]$e.RutaEXE)
            if ($raiz -and -not (Test-Path -LiteralPath $raiz)) { $clase = 'UNIDAD_NO_DISPONIBLE' }
            else                                                { $clase = 'ARCHIVO_ELIMINADO' }
        } elseif ($par.Estado -eq 'AUSENTE')    { $clase = 'REGLA_BORRADA' }
        elseif   ($par.Estado -eq 'INCOMPLETA') { $clase = 'REGLA_INCOMPLETA' }
        elseif   ($par.Estado -eq 'ALTERADA')   { $clase = 'REGLA_ALTERADA' }
        $items.Add([pscustomobject]@{ Entrada = $e; Clase = $clase })
    }
    return $items.ToArray()
}

function Execute-Diagnosticar {
    param($Registro)
    Show-Banner
    Write-Host '  +===================================================================+' -ForegroundColor Cyan
    Write-Host '  | DIAGNOSTICO DE REGLAS (REPARAR / LIMPIAR HUERFANAS)               |' -ForegroundColor Cyan
    Write-Host '  +===================================================================+' -ForegroundColor Cyan
    Write-Host ''

    $cache = Get-ReglasFirewallExistentes -Prefijo $script:PrefijoRegla
    if (-not $cache.Disponible) {
        Write-Host '  [X] No se pudo consultar el firewall. Se cancela para no danar el registro.' -ForegroundColor Red
        Wait-Enter; return
    }

    $items  = @(Get-DiagnosticoReglas -Registro $Registro -Cache $cache)
    $sinReg = @(Get-ReglasSinRegistro -Registro $Registro -Cache $cache)
    $malas  = @($items | Where-Object { $_.Clase -ne 'OK' })

    if ($malas.Count -eq 0 -and $sinReg.Count -eq 0) {
        Write-Host '  [OK] Todas las reglas estan consistentes. No hay huerfanas.' -ForegroundColor Green
        Wait-Enter; return
    }

    foreach ($m in $malas) {
        $color = switch ($m.Clase) {
            'ARCHIVO_ELIMINADO'    { 'Yellow' }
            'UNIDAD_NO_DISPONIBLE' { 'DarkGray' }
            'REGLA_BORRADA'        { 'Red' }
            default                { 'Cyan' }
        }
        $j = Split-Path $m.Entrada.CarpetaJuego -Leaf
        $e = Split-Path $m.Entrada.RutaEXE -Leaf
        Write-Host "  [$($m.Clase)] " -ForegroundColor $color -NoNewline
        Write-Host "- $j\$e" -ForegroundColor Gray
    }
    foreach ($s in $sinReg) {
        Write-Host '  [REGLA_SIN_REGISTRO] ' -ForegroundColor Magenta -NoNewline
        Write-Host "- $($s.DisplayName)" -ForegroundColor Gray
    }
    Write-Host ''

    $reparables = @($malas | Where-Object { $_.Clase -in 'REGLA_BORRADA', 'REGLA_INCOMPLETA', 'REGLA_ALTERADA' })
    $limpiables = @($malas | Where-Object { $_.Clase -in 'ARCHIVO_ELIMINADO', 'REGLA_BORRADA' })
    if (@($malas | Where-Object { $_.Clase -eq 'UNIDAD_NO_DISPONIBLE' }).Count -gt 0) {
        Write-Host '  [i] UNIDAD_NO_DISPONIBLE: unidad desconectada; no se toca (reconectala y repite).' -ForegroundColor DarkGray
    }

    if ($script:DryRun) {
        Write-Host '  [i] Modo Dry Run activo. No se realizan cambios.' -ForegroundColor Yellow
        Wait-Enter; return
    }

    if ($reparables.Count -gt 0) {
        Write-Host "  [R] Reparar $($reparables.Count) par(es): recrear/restaurar reglas (el .exe existe)" -ForegroundColor Green
    }
    if ($limpiables.Count -gt 0 -or $sinReg.Count -gt 0) {
        Write-Host "  [L] Limpiar: quitar $($limpiables.Count) entrada(s) sin archivo/sin reglas y $($sinReg.Count) regla(s) sin registro" -ForegroundColor Yellow
    }
    Write-Host '  [N] Cancelar' -ForegroundColor Gray
    $accion = (Read-Opcion '  Opcion').ToUpper()

    if ($accion -eq 'R' -and $reparables.Count -gt 0) {
        $ok = 0; $fallo = 0
        foreach ($x in $reparables) {
            if (Repair-ReglaBloqueoFirewall -Entrada $x.Entrada -Prefijo $script:PrefijoRegla -Cache $cache -WhatIf:$script:DryRun) { $ok++ } else { $fallo++ }
        }
        [void](Save-Registro -Registro $Registro)
        Write-Host "  [OK] $ok par(es) reparado(s)." -ForegroundColor Green
        if ($fallo -gt 0) { Write-Host "  [!] $fallo par(es) no se pudieron reparar." -ForegroundColor Yellow }
    }
    elseif ($accion -eq 'L' -and ($limpiables.Count -gt 0 -or $sinReg.Count -gt 0)) {
        if (-not (Test-Confirmacion '  Confirmar limpieza? (S/N)')) {
            Write-Host '  [i] Operacion cancelada.' -ForegroundColor Gray
            Wait-Enter; return
        }
        $ids = [System.Collections.Generic.List[string]]::new()
        $fallos = 0
        foreach ($x in $limpiables) {
            if (Remove-ReglaBloqueoFirewall -Entrada $x.Entrada -WhatIf:$script:DryRun) { $ids.Add([string]$x.Entrada.Id) } else { $fallos++ }
        }
        $quitadas = Remove-ReglasRegistro -Registro $Registro -Id $ids.ToArray()

        $sinRegOk = 0
        if ($sinReg.Count -gt 0) {
            if (Remove-ReglaBloqueoFirewall -Name @($sinReg | ForEach-Object { $_.Name }) -WhatIf:$script:DryRun) { $sinRegOk = $sinReg.Count } else { $fallos++ }
        }
        [void](Save-Registro -Registro $Registro)
        Write-Host "  [OK] $quitadas entrada(s) y $sinRegOk regla(s) sin registro eliminadas." -ForegroundColor Green
        if ($fallos -gt 0) { Write-Host "  [!] $fallos operacion(es) fallaron; esas entradas se conservan." -ForegroundColor Yellow }
    }
    else {
        Write-Host '  [i] Operacion cancelada.' -ForegroundColor Gray
    }
    Wait-Enter
}

#==============================================================================
# ELIMINAR
#==============================================================================

function Execute-EliminarEspecificas {
    param($Registro)
    Show-Banner
    $reglas = @($Registro.ReglasCreadas)
    if ($reglas.Count -eq 0) {
        Write-Host '  [i] Sin reglas.' -ForegroundColor Yellow
        Wait-Enter; return
    }

    Write-Host '  +===================================================================+' -ForegroundColor Cyan
    Write-Host '  | SELECCIONAR REGLAS PARA ELIMINAR                                  |' -ForegroundColor Cyan
    Write-Host '  +===================================================================+' -ForegroundColor Cyan
    Write-Host ''

    for ($i = 0; $i -lt $reglas.Count; $i++) {
        $r = $reglas[$i]
        $nombreJuego = Split-Path $r.CarpetaJuego -Leaf
        $nombreEXE   = Split-Path $r.RutaEXE -Leaf
        Write-Host ('  [ {0,3} ]  {1} - {2}' -f ($i + 1), $nombreJuego, $nombreEXE) -ForegroundColor Gray
    }
    Write-Host ''
    $seleccion = Read-Opcion '  Numeros o rangos separados por coma, ej. 1,3,5-7 (0 para cancelar)'
    if ($seleccion -eq '0' -or -not $seleccion) { return }

    $indices = @(ConvertFrom-Seleccion -Texto $seleccion -Max $reglas.Count)
    if ($indices.Count -eq 0) {
        Write-Host '  [X] Seleccion invalida.' -ForegroundColor Red
        Start-Sleep -Milliseconds 900; return
    }

    if ($script:DryRun) {
        Write-Host "  [DRY RUN] Se eliminarian $($indices.Count) regla(s)." -ForegroundColor Yellow
        Wait-Enter; return
    }

    $ids = [System.Collections.Generic.List[string]]::new()
    $fallos = 0
    foreach ($i in $indices) {
        if (Remove-ReglaBloqueoFirewall -Entrada $reglas[$i] -WhatIf:$script:DryRun) { $ids.Add([string]$reglas[$i].Id) } else { $fallos++ }
    }
    $n = Remove-ReglasRegistro -Registro $Registro -Id $ids.ToArray()
    [void](Save-Registro -Registro $Registro)
    Write-Host "  [OK] $n regla(s) eliminadas." -ForegroundColor Green
    if ($fallos -gt 0) { Write-Host "  [!] $fallos no se pudieron eliminar y siguen en el registro." -ForegroundColor Yellow }
    Wait-Enter
}

function Execute-EliminarTodas {
    param($Registro)
    Show-Banner
    $reglas = @($Registro.ReglasCreadas)
    if ($reglas.Count -eq 0) {
        Write-Host '  [i] Sin reglas.' -ForegroundColor Yellow
        Wait-Enter; return
    }

    Write-Host "  [ADVERTENCIA] Se eliminaran $($reglas.Count) reglas. Confirmar? (S/N): " -ForegroundColor Red -NoNewline
    if ((Read-Opcion '') -notmatch '^[SsYy]$') { return }

    if ($script:DryRun) {
        Write-Host "  [DRY RUN] Se eliminarian $($reglas.Count) reglas." -ForegroundColor Yellow
        Wait-Enter; return
    }

    $ids = [System.Collections.Generic.List[string]]::new()
    $fallos = 0
    foreach ($r in $reglas) {
        if (Remove-ReglaBloqueoFirewall -Entrada $r -WhatIf:$script:DryRun) { $ids.Add([string]$r.Id) } else { $fallos++ }
    }
    $n = Remove-ReglasRegistro -Registro $Registro -Id $ids.ToArray()
    [void](Save-Registro -Registro $Registro)
    Write-Host "  [OK] $n reglas eliminadas." -ForegroundColor Green
    if ($fallos -gt 0) { Write-Host "  [!] $fallos no se pudieron eliminar y siguen en el registro." -ForegroundColor Yellow }

    # Restos del gestor que el registro no reclama (consulta fresca tras borrar).
    $cache = Get-ReglasFirewallExistentes -Prefijo $script:PrefijoRegla
    if ($cache.Disponible) {
        $sinReg = @(Get-ReglasSinRegistro -Registro $Registro -Cache $cache)
        if ($sinReg.Count -gt 0) {
            Write-Host ''
            Write-Host "  [i] Hay $($sinReg.Count) regla(s) del gestor en el firewall que no estaban en el registro." -ForegroundColor Yellow
            if (Test-Confirmacion '  Eliminarlas tambien? (S/N)') {
                if (Remove-ReglaBloqueoFirewall -Name @($sinReg | ForEach-Object { $_.Name }) -WhatIf:$script:DryRun) {
                    Write-Host "  [OK] $($sinReg.Count) regla(s) sin registro eliminadas." -ForegroundColor Green
                } else {
                    Write-Host '  [!] Alguna no se pudo eliminar.' -ForegroundColor Yellow
                }
            }
        }
    }
    Wait-Enter
}

#==============================================================================
# ADMINISTRAR RUTAS
#==============================================================================

function Execute-GestionarRutas {
    param($Registro)
    while ($true) {
        Show-Banner
        Write-Host '  +-------------------------------------------------------------------+' -ForegroundColor Cyan
        Write-Host '  | ADMINISTRADOR DE RUTAS                                            |' -ForegroundColor Cyan
        Write-Host '  +-------------------------------------------------------------------+' -ForegroundColor Cyan
        Write-Host "  Ruta activa: $($Registro.RutaActiva)" -ForegroundColor Yellow
        Write-Host ''

        $rutas = @($Registro.RutasBase)
        if ($rutas.Count -eq 0) {
            Write-Host '  (sin rutas configuradas)' -ForegroundColor DarkGray
        } else {
            for ($i = 0; $i -lt $rutas.Count; $i++) {
                $ruta     = $rutas[$i]
                $activa   = (Test-SamePath $ruta $Registro.RutaActiva)
                $marcador = if ($activa) { ' << ACTIVA' } else { '' }
                $color    = if ($activa) { 'Green' } else { 'Gray' }
                Write-Host "  [$($i + 1)] $ruta" -ForegroundColor $color -NoNewline
                Write-Host $marcador -ForegroundColor White
            }
        }
        Write-Host ''
        Write-Host '  [1] Agregar ruta   [2] Cambiar activa   [3] Eliminar   [0] Volver' -ForegroundColor White
        $opc = Read-Opcion '  Opcion'

        switch ($opc) {
            '1' {
                $nueva = Read-Opcion '  Ruta completa'
                if ($nueva) {
                    switch (Add-RutaBaseRegistro -Registro $Registro -Path $nueva) {
                        'Agregada' {
                            if (-not $Registro.RutaActiva) {
                                $Registro.RutaActiva = @($Registro.RutasBase)[-1]
                                $script:RutaActiva   = $Registro.RutaActiva
                            }
                            [void](Save-FirewallRegistro -Registro $Registro -Path $script:RegistroPath)
                            Write-Host '  [OK] Ruta agregada.' -ForegroundColor Green
                        }
                        'Existe'    { Write-Host '  [!] Ya existe.' -ForegroundColor Yellow }
                        'Protegida' { Write-Host '  [X] Esa ruta esta dentro de la carpeta de Windows: no se permite.' -ForegroundColor Red }
                        default     { Write-Host '  [X] Ruta invalida (no es una carpeta existente).' -ForegroundColor Red }
                    }
                }
                Start-Sleep -Milliseconds 900
            }
            '2' {
                $idx = Read-IndiceValido '  Numero de ruta' $rutas.Count
                if ($idx -ge 0) {
                    $Registro.RutaActiva = $rutas[$idx]; $script:RutaActiva = $rutas[$idx]
                    [void](Save-FirewallRegistro -Registro $Registro -Path $script:RegistroPath)
                    Write-Host '  [OK] Ruta activa cambiada.' -ForegroundColor Green
                } else {
                    Write-Host '  [X] Numero invalido.' -ForegroundColor Red
                }
                Start-Sleep -Milliseconds 900
            }
            '3' {
                $idx = Read-IndiceValido '  Numero a eliminar' $rutas.Count
                if ($idx -ge 0) {
                    $elim = $rutas[$idx]
                    [void](Remove-RutaBaseRegistro -Registro $Registro -Path $elim)
                    if (Test-SamePath $Registro.RutaActiva $elim) {
                        $Registro.RutaActiva = if ($Registro.RutasBase.Count -gt 0) { $Registro.RutasBase[0] } else { '' }
                        $script:RutaActiva   = $Registro.RutaActiva
                    }
                    [void](Save-FirewallRegistro -Registro $Registro -Path $script:RegistroPath)
                    Write-Host '  [OK] Ruta eliminada (las reglas ya creadas no se tocan).' -ForegroundColor Green
                } else {
                    Write-Host '  [X] Numero invalido.' -ForegroundColor Red
                }
                Start-Sleep -Milliseconds 900
            }
            '0' { return }
            default { Write-Host '  [X] Opcion invalida.' -ForegroundColor Red; Start-Sleep -Milliseconds 800 }
        }
    }
}

#==============================================================================
# PROGRAMA PRINCIPAL
#==============================================================================

# Una sola instancia a la vez: dos procesos escribiendo el mismo registro se
# pisarian entre si.
$mutexNombre = 'Global\GestorFirewallJuegos_' + (Get-HashRuta -Path $script:RegistroPath -Length 16)
$script:Mutex = New-Object System.Threading.Mutex($false, $mutexNombre)
$mutexTomado = $false
try {
    $mutexTomado = $script:Mutex.WaitOne(0)
} catch [System.Threading.AbandonedMutexException] {
    $mutexTomado = $true   # la instancia anterior murio sin liberarlo: ahora es nuestro
}
if (-not $mutexTomado) {
    Write-Host '  [X] Ya hay otra instancia del gestor abierta con este registro.' -ForegroundColor Red
    Read-Host '  Presiona Enter para salir' | Out-Null
    $script:Mutex.Dispose()
    exit 1
}

try {
    try {
        $registro = Import-FirewallRegistro -Path $script:RegistroPath
    } catch {
        Write-Host "  [X] No se pudo leer el registro: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host '      No se continua para no sobrescribirlo. Revisa permisos/bloqueos y reintenta.' -ForegroundColor Yellow
        Read-Host '  Presiona Enter para salir' | Out-Null
        exit 1
    }

    # Ruta activa: la guardada si es valida; si no, la primera ruta base valida.
    # (Ya NO se usa el directorio actual: una consola elevada arranca en System32.)
    $activaValida = $registro.RutaActiva -and (Test-Path -LiteralPath $registro.RutaActiva -PathType Container)
    if (-not $activaValida) {
        $registro.RutaActiva = ''
        foreach ($r in $registro.RutasBase) {
            if (Test-Path -LiteralPath $r -PathType Container) { $registro.RutaActiva = $r; break }
        }
        [void](Save-FirewallRegistro -Registro $registro -Path $script:RegistroPath)
    }
    $script:RutaActiva = $registro.RutaActiva

    $salir = $false
    while (-not $salir) {
        $opcion = Show-Menu -Registro $registro
        switch ($opcion.ToUpper()) {
            '1' { Execute-EscanearYCrear -Registro $registro }
            '2' { Execute-EscanearYCrear -Registro $registro -Global }
            '3' { Execute-VerReglas -Registro $registro }
            '4' { Execute-Diagnosticar -Registro $registro }
            '5' { Execute-EliminarEspecificas -Registro $registro }
            '6' { Execute-EliminarTodas -Registro $registro }
            '7' { Execute-GestionarRutas -Registro $registro }
            '8' { Execute-EscanearYCrear -Registro $registro -Reescanear }
            'D' {
                $script:DryRun = -not $script:DryRun
                $estado = if ($script:DryRun) { 'ACTIVADO' } else { 'DESACTIVADO' }
                Write-Host "  [i] Modo Dry Run: $estado" -ForegroundColor Yellow
                Start-Sleep -Milliseconds 900
            }
            '0' { Write-Host '  [ >] Hasta pronto!' -ForegroundColor Cyan; $salir = $true }
            default { Write-Host '  [X] Opcion invalida.' -ForegroundColor Red; Start-Sleep -Milliseconds 800 }
        }
    }
} finally {
    try { $script:Mutex.ReleaseMutex() } catch { }
    $script:Mutex.Dispose()
}
