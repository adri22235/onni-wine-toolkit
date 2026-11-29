# onni-wine-toolkit

![Status: Fixed Upstream](https://img.shields.io/badge/Upstream_Status-Fixed_in_24h_(66_installers)-brightgreen)
![Tested On](https://img.shields.io/badge/Verified-Debian_13.8_%7C_Ubuntu_24.04_(Wine_9%2F10)-blue)
![License: MIT](https://img.shields.io/badge/License-MIT-yellow)

> **UPDATE (2026-11-29) — FIXED UPSTREAM BY SE7EN SOLUTIONS (`onni`)!**
>
> En menos de **24 horas** desde el envío del informe técnico y el código Rust de referencia ([`render_hwnd_fallback.rs`](./upstream-rust-fix/render_hwnd_fallback.rs)), el equipo de **SE7EN Solutions** confirmó la integración oficial del enfoque de fallback **`CreateSwapChainForHwnd`** en el asistente de `onni` y la corrección de la validación de permisos del almacén para prefijos privados de Wine:
> - **Reconstruidos los instaladores de los 66 juegos** + **62 paquetes de actualización del launcher**.
> - **Verificados oficialmente en Debian 13.8 y Ubuntu 24.04** bajo **Wine 9 y Wine 10** (GTA V, Euro Truck Simulator 2, Black Mesa y Forza Horizon 6 instalando, actualizando y desinstalando limpiamente).
> - **Bonus:** durante las pruebas en Debian/Wine derivadas de este reporte, el equipo también detectó y corrigió un fallo adicional en la ventana de **`Se7enPatch` (`0.2.3`)**.
>
> *Si descargas los instaladores nuevos directamente desde 7Launcher ya incluyen el fix oficial de serie. `onni_wine_patcher.py` sigue disponible aquí como herramienta de compatibilidad para instaladores/desinstaladores antiguos o archivados previos a la actualización del 29/11/2026.*

Toolkit de compatibilidad Wine / Proton / Linux para instaladores y desinstaladores basados en el motor Rust **`onni`** (usado en los instaladores modernos de **7Launcher**, como GTA V y ETS2).

Incluye:
1. **`onni_wine_patcher.py`** — Parcheador binario universal en Python 3 (cero dependencias externas, sin offsets fijos) que resuelve dinámicamente los puntos exactos mediante la tabla IAT y análisis x86_64.
2. **`upstream-rust-fix/`** — Informe técnico forense + implementación de referencia en Rust (`windows` crate) lista para enviar a los desarrolladores de `onni` (`@ansidium` / SE7EN Solutions) para soporte nativo en Wine/Proton.

---

## ¿Qué errores soluciona?

1. **Error de permisos SDDL en Wine:**
   ```text
   the installer store `C:\ProgramData\onni` can be changed by users other than administrators:
   remove it or restore its permissions
   ```
   *Causa:* Wine traduce los permisos POSIX del propietario del directorio a un SID sintético (`S-1-5-21-*-1000`) que la comprobación estricta SDDL (`O:BAD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)`) rechaza.

2. **Error `0x80004001 (E_NOTIMPL)` al mostrar el asistente gráfico:**
   ```text
   cannot show the wizard window: the window cannot be shown: No implementado. (0x80004001)
   ```
   *Causa:* `onni-ui` crea la ventana con `WS_EX_NOREDIRECTIONBITMAP` y fuerza `IDXGIFactory2::CreateSwapChainForComposition` + `dcomp.dll!DCompositionCreateDevice`, ambos *stubs* (`E_NOTIMPL`) en Wine 9.0. El parche reescribe la ruta in-place hacia **`IDXGIFactory2::CreateSwapChainForHwnd`** (`DXGI_ALPHA_MODE_UNSPECIFIED`), manteniendo intacto todo el renderizado Direct2D/DirectWrite por hardware.

---

## Uso rápido (`onni_wine_patcher.py`)

Requiere únicamente **Python 3.8+** (solo librería estándar).

```bash
# 1. Modo análisis sin modificar nada (dry-run)
python3 onni_wine_patcher.py --dry-run ~/Descargas/7l_gtav_setup.exe

# 2. Parchear in-place (crea copia de seguridad .bak automáticamente)
python3 onni_wine_patcher.py ~/Descargas/7l_gtav_setup.exe

# 3. Parchear a un archivo de salida distinto
python3 onni_wine_patcher.py ~/Descargas/7l_gtav_setup.exe -o ~/Descargas/7l_gtav_setup_wine.exe

# 4. Parchear también un desinstalador existente
python3 onni_wine_patcher.py ~/.wine/drive_c/ProgramData/onni/Uninstall/7launcher-gtav/uninstall.exe
```

### Flags disponibles

| Flag | Descripción |
| :--- | :--- |
| `-o, --output PATH` | Escribe el binario parcheado en `PATH` sin tocar el original. |
| `--dry-run` | Verifica todas las firmas IAT/x86_64 sin escribir en disco. |
| `--no-backup` | No crea `.bak` al parchear in-place. |
| `--skip-sddl` | Omite el bypass SDDL de `C:\ProgramData\onni`. |
| `--skip-gui` | Omite el parche `CreateSwapChainForComposition` -> `CreateSwapChainForHwnd`. |

---

## Contribución Upstream para los desarrolladores (`upstream-rust-fix/`)

- [`upstream-rust-fix/UPSTREAM_ISSUE_REPORT.md`](./upstream-rust-fix/UPSTREAM_ISSUE_REPORT.md) — Informe técnico completo listo para abrir issue o enviar por correo a `@ansidium` / SE7EN Solutions.
- [`upstream-rust-fix/render_hwnd_fallback.rs`](./upstream-rust-fix/render_hwnd_fallback.rs) — Implementación de referencia en Rust con detección `ntdll!wine_get_version`, fallback `CreateSwapChainForHwnd` ante `E_NOTIMPL` y `dcomp: Option<DCompState>` sin afectar a Windows nativo.

---

## Autoría y Licencia

Desarrollado por **Adrián García Casado (`@adri22235`)** — García Casado Security Research, con fines de interoperabilidad de software bajo Linux/Wine (Art. 6 Directiva 2009/24/CE / Art. 100.5 TRLPI). Licencia **MIT**.
