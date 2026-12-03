@{
    RootModule        = 'GestorFirewallCore.psm1'
    ModuleVersion     = '3.1.0'
    GUID              = 'b8e5d2a1-4c7f-4e93-9a6d-2f1b8c3e7d40'
    Author            = 'redalk'
    Description       = 'Nucleo del Gestor de Firewall para Juegos: registro (JSON atomico), busqueda de ejecutables y reglas de bloqueo de red con identidad unica.'
    PowerShellVersion = '5.1'
    FunctionsToExport = @(
        # PathHelpers
        'Get-NormalizedPath',
        'Test-SamePath',
        'Get-HashRuta',
        'Test-RutaProtegida',
        # Registro
        'New-RegistroVacio',
        'New-EntradaRegla',
        'Import-FirewallRegistro',
        'Save-FirewallRegistro',
        'Test-CarpetaProcesada',
        'Add-CarpetaProcesada',
        'Sync-CarpetasProcesadas',
        'Add-ReglaRegistro',
        'Remove-ReglasRegistro',
        'Add-RutaBaseRegistro',
        'Remove-RutaBaseRegistro',
        # Busqueda
        'Find-ExecutablesEnCarpeta',
        'Find-ExecutableRecursivo',
        'Find-JuegosConEjecutables',
        # Firewall
        'Get-IdRegla',
        'Get-NombreRegla',
        'Get-ReglasFirewallExistentes',
        'Get-EstadoParReglas',
        'Get-ReglasSinRegistro',
        'New-ReglaBloqueoFirewall',
        'Remove-ReglaBloqueoFirewall',
        'Repair-ReglaBloqueoFirewall'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
    PrivateData = @{
        PSData = @{
            Tags = @('firewall', 'games', 'network', 'block')
        }
    }
}
