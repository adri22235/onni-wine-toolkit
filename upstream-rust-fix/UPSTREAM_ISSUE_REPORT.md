# Wine / Proton Compatibility Report for `onni`: `E_NOTIMPL (0x80004001)` in Wizard UI & SDDL Store Check

> **Resolution (2026-11-29) — FIXED UPSTREAM!**  
> Within 24 hours of submitting this report and [`render_hwnd_fallback.rs`](./render_hwnd_fallback.rs), the **SE7EN Solutions** team confirmed adopting the `CreateSwapChainForHwnd` fallback approach in the `onni` wizard and fixing the store permission check for private Wine prefixes. All **66 game installers** and **62 launcher update packages** were rebuilt and verified on **Debian 13.8** and **Ubuntu 24.04** under **Wine 9 & 10** (also uncovering and fixing an independent `Se7enPatch 0.2.3` window bug during Wine testing).

**Target:** `onni` installer/uninstaller framework (`https://github.com/ansidium/onni`, shipped with 7Launcher installers such as `7l_gtav_setup.exe` v1.7.5.1)  
**Environment tested:** Debian 13.8 (Trixie) x86_64, Wine 9.0 (Wow64), Mesa 25.0.7 (Intel Iris Xe TGL GT2)  
**Author:** Adrián García Casado (`@adri22235`)

---

## Summary

Previous 7Launcher installers built on Inno Setup worked out of the box under Wine / Proton / Steam Deck. After migrating to `onni`, running an installer or uninstaller under Wine fails at two points:

1. **SDDL store verification (`crates/onni-windows/src/fs.rs`):**
   ```text
   the installer store `C:\ProgramData\onni` can be changed by users other than administrators:
   remove it or restore its permissions
   ```
2. **Wizard GUI initialization (`crates/onni-ui/src/window.rs` & `render.rs`):**
   ```text
   cannot show the wizard window: the window cannot be shown: Not implemented. (0x80004001)
   ```

Both failures have clean, minimal fixes in Rust that preserve **100% of `onni`'s existing Windows 10/11 security hardening and DirectComposition rendering path**, while restoring full GUI compatibility on Wine / Proton.

---

## Root Cause 1 — DirectComposition Stubs in Wine (`0x80004001` / `E_NOTIMPL`)

### Observed Wine Trace

```text
00d4:fixme:dwmapi:DwmSetWindowAttribute (0000000000010056, 14, ..., 4) stub
00d4:fixme:dwmapi:DwmExtendFrameIntoClientArea (0000000000010056, ...) stub
00d4:fixme:dxgi:dxgi_factory_CreateSwapChainForComposition iface ..., swapchain ... stub!
```

### Technical Details

In `onni-ui`, the rendering backend is pure **Direct2D (`ID2D1DeviceContext`) + DXGI (`IDXGISwapChain1`)**; DirectComposition (`IDCompositionDevice` / `IDCompositionTarget` / `IDCompositionVisual`) is only used to bind the swapchain to the wizard `HWND`:

1. `CreateWindowExW` creates the wizard window with `WS_EX_NOREDIRECTIONBITMAP` (`0x00200000`).
2. `render.rs` builds a `DXGI_SWAP_CHAIN_DESC1` with `AlphaMode = DXGI_ALPHA_MODE_PREMULTIPLIED` and calls `IDXGIFactory2::CreateSwapChainForComposition`.
3. Immediately afterward, it calls `dcomp.dll!DCompositionCreateDevice` -> `CreateTargetForHwnd` -> `CreateVisual` -> `SetContent` -> `SetRoot` -> `Commit`.
4. In Wine 9.0 (and most Proton builds), **both** `IDXGIFactory2::CreateSwapChainForComposition` and `dcomp.dll!DCompositionCreateDevice` are unimplemented stubs returning `E_NOTIMPL` (`0x80004001`).

### Verified Fix

We empirically verified (by hot-patching the swapchain creation path in `7l_gtav_setup.exe` v1.7.5.1 under Wine 9.0) that replacing the composition binding with **`IDXGIFactory2::CreateSwapChainForHwnd`** makes the **entire Direct2D + DirectWrite wizard UI render and present frames natively** with zero modifications to any drawing, layout, resize (`ResizeBuffers`), or `Present` code:

- Detect Wine once via `GetModuleHandleW(w!("ntdll.dll"))` + `GetProcAddress(..., s!("wine_get_version"))` (and also catch `E_NOTIMPL` on `CreateSwapChainForComposition` / `DCompositionCreateDevice`).
- Omit `WS_EX_NOREDIRECTIONBITMAP` on `CreateWindowExW` when DirectComposition is unavailable.
- Use `IDXGIFactory2::CreateSwapChainForHwnd(d3d_device, hwnd, &desc, None, None)` with `AlphaMode = DXGI_ALPHA_MODE_UNSPECIFIED`.
- Store DirectComposition handles as `Option<DCompState>` inside `RenderState` so `Drop` releases only active COM objects.

See [`render_hwnd_fallback.rs`](./render_hwnd_fallback.rs) for the complete drop-in Rust reference implementation.

---

## Root Cause 2 — Synthetic User SID in Wine's NTFS ACL Mapping

### Technical Details

`onni` hardens `C:\ProgramData\onni` with:
```text
O:BAD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)
```
and subsequently queries the directory DACL to verify that no non-administrator principal has write permissions.

Under Wine, POSIX ownership (`uid` of the Linux user with mode `0750`) is mapped into `GetNamedSecurityInfoW` as an `ALLOW` ACE granting write/full permissions to the synthetic Wine user SID (`S-1-5-21-...-1000`). Even though that Wine user is a member of `BUILTIN\Administrators`, the strict SID check flags the ACE as writable by a non-administrator and aborts before installation or uninstallation begins.

### Proposed Fix

Keep strict SDDL verification unconditionally enabled on native Windows, and skip (or relax to accept the current admin user SID) only when `is_running_under_wine()` returns `true` (`ntdll!wine_get_version` is exported). Because `wine_get_version` never exists on real Windows `ntdll.dll`, native Windows security guarantees remain 100% unchanged.

---

## Empirical Validation Results

Tested with `7l_gtav_setup.exe` (v1.7.5.1) on Debian 13.8 + Wine 9.0 + Mesa 25.0.7 (Intel Iris Xe):

- Before patch: immediate crash on launch (`the installer store ... can be changed by users other than administrators` -> then `cannot show the wizard window: ... (0x80004001)`).
- After applying the exact `CreateSwapChainForHwnd` + `WS_EX_NOREDIRECTIONBITMAP=0` + `AlphaMode=UNSPECIFIED` + SDDL logic:
  - Direct2D pipeline (`d2d_device_context_BeginDraw` / `DrawGeometry` / `EndDraw` -> `d3d11_swapchain_Present`) succeeds cleanly with hardware acceleration.
  - Wizard window maps visibly at `768x512` (`IsViewable`), rendering full UI typography and graphics with zero errors and clean COM teardown on exit.
