# Gestor de Firewall para Juegos

Herramienta de consola para **PowerShell 5.1** que escanea las carpetas de tus juegos, detecta sus ejecutables `.exe` y crea en el Firewall de Windows un **par de reglas de bloqueo** (Outbound + Inbound) por cada uno. Lleva un registro en JSON de lo que creó, así que puede repararlo, auditarlo y deshacerlo.

> Requiere **Windows** y **privilegios de administrador** (si no se ejecuta elevado, se relanza solo con UAC).

## Características

- Escaneo con límite de profundidad (3 niveles) sobre una o varias rutas base.
- Por cada juego toma **todos** los `.exe` de su carpeta y de sus subcarpetas (hasta esa profundidad), no solo los de la primera carpeta que encuentra. Así se cubren casos como `Juego\Launcher.exe` + `Juego\Binaries\Win64\Juego-Win64-Shipping.exe`.
- Pares de reglas OUT/IN **con identidad única**: cada regla se identifica por un hash de la ruta del `.exe`. Dos juegos con el mismo nombre de carpeta o de ejecutable nunca colisionan, y borrar uno no afecta al otro.
- Los escaneos repetidos **no recorren** en disco los juegos ya procesados.
- Detección de `.exe` nuevos dentro de juegos ya procesados (opción **[8]**, re-escaneo completo).
- Diagnóstico con **reparar** y **limpiar**: reglas borradas a mano, pares incompletos, reglas deshabilitadas o que dejaron de ser *Block*, ejecutables eliminados y reglas del gestor que el registro no conoce.
- Si una unidad está desconectada (disco externo, red), sus reglas **no** se tratan como huérfanas.
- Guardado del registro **atómico** (temporal + reemplazo) con copia `.bak`; si el JSON se corrompe, se restaura desde la copia y el dañado se conserva como `.corrupt-<fecha>`.
- Modo simulación `-DryRun`: muestra qué haría sin tocar el firewall ni el registro.
- Protección: nunca crea reglas sobre `%SystemRoot%` (`powershell.exe`, `svchost.exe`...) y ignora junctions y symlinks.
- Una sola instancia a la vez (mutex) para que dos procesos no se pisen el registro.

## Requisitos

- Windows con PowerShell 5.1 o superior.
- Módulo `NetSecurity` (incluido en Windows) y Firewall de Windows activo.
- Ejecutar como administrador.

## Uso

```powershell
# Clona o descarga el repositorio y, dentro de la carpeta:
.\GestorFirewallJuegos.ps1

# Modo simulación (no modifica nada)
.\GestorFirewallJuegos.ps1 -DryRun
```

Si la política de ejecución bloquea el script:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\GestorFirewallJuegos.ps1
```

La primera vez, entra en **[7] Administrar rutas** y agrega la carpeta donde instalas tus juegos (por ejemplo `D:\Games`). Cada subcarpeta de primer nivel se trata como un juego, y se bloquean todos los `.exe` que haya dentro de ella, en cualquier subcarpeta hasta 3 niveles de profundidad.

### Menú

| Opción | Acción |
|---|---|
| `1` | Escanear la ruta activa (omite juegos ya procesados) |
| `2` | Escaneo global de todas las rutas guardadas |
| `3` | Ver reglas creadas y su estado |
| `4` | Diagnosticar: reparar o limpiar reglas huérfanas |
| `5` | Eliminar reglas específicas (acepta `1,3,5-7`) |
| `6` | Eliminar todas las reglas |
| `7` | Administrar rutas de juegos |
| `8` | Re-escanear todo (detecta `.exe` nuevos en juegos ya procesados) |
| `D` | Activar/desactivar el modo simulación |
| `0` | Salir |

## Cómo funcionan las reglas

Por cada ejecutable se crean dos reglas, identificadas por su propiedad `Name` (única en el firewall):

| Dirección | `Name` | `DisplayName` |
|---|---|---|
| Outbound | `GB-<hash12>-OUT` | `GAME_BLOCK - <Juego> - <exe> [<sufijo>]` |
| Inbound | `GB-<hash12>-IN` | `GAME_BLOCK - <Juego> - <exe> [<sufijo>] (IN)` |

Para verlas desde PowerShell:

```powershell
Get-NetFirewallRule -Name 'GB-*' | Format-Table Name, DisplayName, Direction, Action, Enabled
```

Un `.exe` que se **mueve de carpeta** cuenta como uno nuevo (su hash cambia). Las reglas del anterior quedan huérfanas y la opción `4` las limpia.

## Estructura

```
GestorFirewallJuegos.ps1          # Interfaz (menú)
GestorFirewallCore/
├── GestorFirewallCore.psd1       # Manifiesto (versión, funciones exportadas)
├── GestorFirewallCore.psm1       # Cargador del módulo
└── Public/
    ├── PathHelpers.ps1           # Normalización, hash de ruta, rutas protegidas
    ├── Registro.ps1              # Persistencia JSON atómica y mutaciones del registro
    ├── Busqueda.ps1              # Detección de juegos y ejecutables
    └── Firewall.ps1              # Creación, estado, reparación y borrado de reglas
```

El registro se guarda junto al script en `firewall_registro.json` (no se sube a Git: ver `.gitignore`).

## Pruebas manuales

No hay pruebas automatizadas. Para validar en una máquina Windows (como administrador):

1. **Dry-run:** con `-DryRun`, el JSON no cambia y `Get-NetFirewallRule -DisplayName 'GAME_BLOCK*'` no muestra reglas nuevas.
2. **Todos los `.exe`:** crea `Juego\a.exe`, `Juego\bin\b.exe` y `Juego\bin\x64\c.exe`; el escaneo debe informar "3 exe" y crear 6 reglas.
3. **Colisiones:** crea dos carpetas de juego con el mismo nombre y el mismo `.exe` en rutas distintas; deben aparecer 4 reglas con `Name` diferente.
4. **Escaneo repetido:** la opción `1` informa "Omitidos (ya procesados)"; copia un `.exe` nuevo a un juego procesado: `1` no lo ve y `8` lo agrega.
5. **Diagnóstico:** borra a mano una regla `-IN` (aparece `REGLA_INCOMPLETA`, `R` la recrea); deshabilita otra (`REGLA_ALTERADA`); elimina un `.exe` (`ARCHIVO_ELIMINADO`, `L` limpia).
6. **Borrado selectivo:** elimina solo el juego A y confirma que las reglas del gemelo B siguen.
7. **Registro perdido:** borra el JSON y escanea; las reglas existentes se adoptan sin duplicarse.
8. **Corrupción:** trunca el JSON y reinicia; debe restaurar desde `.bak`.


## Limitaciones conocidas

- Se bloquean **todos** los `.exe` encontrados, incluidos desinstaladores, reportadores de errores e instaladores de redistribuibles (`vcredist`, `DXSETUP`...). Un juego puede generar decenas de pares de reglas; crearlas lleva unos segundos por ejecutable. Si no quieres alguno, elimínalo con la opción `5`.
- Los `.exe` a más de 3 niveles de profundidad dentro de un juego no se detectan (`$script:MaxDepth` en `GestorFirewallJuegos.ps1`).
- Solo se bloquean ejecutables; no se gestionan reglas por puerto, IP ni servicio.

## Licencia

Distribuido bajo la licencia [MIT](LICENSE).

## Aviso

Esta herramienta modifica el Firewall de Windows. Úsala bajo tu responsabilidad y prueba primero con `-DryRun`. Bloquear la red de un juego puede impedir su funcionamiento en línea, y es reversible con la opción `6`.