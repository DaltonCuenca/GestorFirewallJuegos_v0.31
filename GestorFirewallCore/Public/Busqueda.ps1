# ==============================================================================
# Busqueda.ps1  -  Deteccion de ejecutables en carpetas de juegos
# ==============================================================================
# Nucleo puro (sin Write-Host). La UI puede recibir progreso via los callbacks
# -OnFound / -OnOmitida de Find-JuegosConEjecutables.
# Se usa enumeracion .NET (mas rapida que Get-ChildItem en PS 5.1) y se ignoran
# los puntos de reanalisis (junctions/symlinks) para evitar ciclos y escapes.

function Get-SubcarpetasSeguras {
    # Privado: subcarpetas directas, sin puntos de reanalisis. Tolera accesos
    # denegados y carpetas que desaparecen mientras se enumeran.
    param([Parameter(Mandatory)][string]$Path)

    $res = [System.Collections.Generic.List[System.IO.DirectoryInfo]]::new()
    try {
        $di = [System.IO.DirectoryInfo]::new($Path)
        foreach ($s in $di.EnumerateDirectories()) {
            if ($s.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { continue }
            $res.Add($s)
        }
    } catch { }
    return $res.ToArray()
}

function Find-ExecutablesEnCarpeta {
    <#
    .SYNOPSIS
        Devuelve los .exe directos (no recursivo) de una carpeta. Array vacio si
        la carpeta no existe o no hay ejecutables. Valida la extension exacta:
        el filtro '*.exe' de Windows tambien casa con '.exe1', '.exe_', etc.
    #>
    [CmdletBinding()]
    [OutputType([System.IO.FileInfo[]])]
    param(
        [Parameter(Mandatory)][string]$CarpetaPath
    )
    $res = [System.Collections.Generic.List[System.IO.FileInfo]]::new()
    try {
        $di = [System.IO.DirectoryInfo]::new($CarpetaPath)
        if ($di.Exists) {
            foreach ($f in $di.EnumerateFiles('*.exe')) {
                if ($f.Extension.Equals('.exe', [System.StringComparison]::OrdinalIgnoreCase)) { $res.Add($f) }
            }
        }
    } catch { }
    return $res.ToArray()
}

function Find-ExecutableRecursivo {
    <#
    .SYNOPSIS
        Devuelve TODOS los .exe de la carpeta raiz y de todas sus subcarpetas
        hasta MaxDepth niveles (no se detiene en la primera carpeta con
        ejecutables). Ignora junctions/symlinks. Orden estable por ruta.
    .OUTPUTS
        System.IO.FileInfo[]  (vacio si no hay ninguno)
    #>
    [CmdletBinding()]
    [OutputType([System.IO.FileInfo[]])]
    param(
        [Parameter(Mandatory)][string]$Path,
        [int]$CurrentDepth = 0,
        [int]$MaxDepth = 3
    )

    $todos = [System.Collections.Generic.List[System.IO.FileInfo]]::new()
    $pila  = [System.Collections.Generic.Stack[object]]::new()
    $pila.Push([pscustomobject]@{ Ruta = $Path; Prof = $CurrentDepth })

    while ($pila.Count -gt 0) {
        $nodo = $pila.Pop()
        foreach ($f in @(Find-ExecutablesEnCarpeta -CarpetaPath $nodo.Ruta)) { $todos.Add($f) }
        if ($nodo.Prof -lt $MaxDepth) {
            foreach ($sub in @(Get-SubcarpetasSeguras -Path $nodo.Ruta)) {
                $pila.Push([pscustomobject]@{ Ruta = $sub.FullName; Prof = ($nodo.Prof + 1) })
            }
        }
    }

    $todos.Sort([System.Comparison[System.IO.FileInfo]] {
            param($a, $b)
            [string]::Compare($a.FullName, $b.FullName, [System.StringComparison]::OrdinalIgnoreCase)
        })
    return $todos.ToArray()
}

function Find-JuegosConEjecutables {
    <#
    .SYNOPSIS
        Para cada subcarpeta de primer nivel de las RutasBase (un "juego"),
        reune TODOS los .exe que contiene, incluidos los de sus subcarpetas
        hasta MaxDepth niveles.
    .PARAMETER CarpetasOmitir
        HashSet (OrdinalIgnoreCase) de rutas NORMALIZADAS de juegos que se saltan
        SIN recorrerlas (p. ej. Registro.CarpetasProcesadas). Evita el costo de
        escanear en disco lo que ya esta procesado. Omitir este parametro fuerza
        el recorrido completo (re-escaneo).
    .PARAMETER OnFound
        Scriptblock opcional invocado con cada juego hallado (progreso en UI).
    .PARAMETER OnOmitida
        Scriptblock opcional invocado con la ruta de cada carpeta omitida.
    .OUTPUTS
        PSCustomObject[] { CarpetaJuego, NombreJuego, NumEXEs, EXEs }
    #>
    [CmdletBinding()]
    [OutputType([psobject[]])]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][AllowNull()][string[]]$RutasBase,
        [int]$MaxDepth = 3,
        [System.Collections.Generic.HashSet[string]]$CarpetasOmitir,
        [scriptblock]$OnFound,
        [scriptblock]$OnOmitida
    )

    $encontrados = [System.Collections.Generic.List[object]]::new()
    foreach ($base in @($RutasBase)) {
        if ([string]::IsNullOrWhiteSpace($base)) { continue }
        if (-not (Test-Path -LiteralPath $base -PathType Container)) {
            Write-Warning "Ruta base no disponible, se omite: '$base'"
            continue
        }
        if (Test-RutaProtegida $base) {
            Write-Warning "Ruta base protegida (carpeta de Windows), se omite: '$base'"
            continue
        }

        foreach ($c in @(Get-SubcarpetasSeguras -Path $base)) {
            # Por si la base es una raiz de unidad: nunca entrar en C:\Windows.
            if (Test-RutaProtegida $c.FullName) { continue }

            if ($CarpetasOmitir -and $CarpetasOmitir.Contains((Get-NormalizedPath $c.FullName))) {
                if ($OnOmitida) { & $OnOmitida $c.FullName }
                continue
            }

            $exes = @(Find-ExecutableRecursivo -Path $c.FullName -CurrentDepth 0 -MaxDepth $MaxDepth)
            if ($exes.Count -gt 0) {
                $juego = [pscustomobject]@{
                    CarpetaJuego = $c.FullName
                    NombreJuego  = $c.Name
                    NumEXEs      = $exes.Count
                    EXEs         = $exes
                }
                $encontrados.Add($juego)
                if ($OnFound) { & $OnFound $juego }
            }
        }
    }

    # Devolver los elementos al pipeline; el llamador usa @() para colectar.
    return $encontrados.ToArray()
}