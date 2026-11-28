//! Reference upstream fix for `onni` (`crates/onni-ui` + `crates/onni-windows`)
//! to run natively on Wine / Proton / Steam Deck without `E_NOTIMPL (0x80004001)`
//! or synthetic-SID SDDL rejections, while keeping 100% original behavior on Windows.
//!
//! Target modules:
//!   - `crates/onni-windows/src/wine.rs`  (shared `is_running_under_wine()` helper)
//!   - `crates/onni-ui/src/window.rs`     (avoid `WS_EX_NOREDIRECTIONBITMAP` when DComp unavailable)
//!   - `crates/onni-ui/src/render.rs`     (`CreateSwapChainForHwnd` fallback + `Option<DCompState>`)
//!   - `crates/onni-windows/src/fs.rs`    (tolerate Wine's POSIX-mapped admin user SID in store DACL)

#![allow(dead_code, unused_imports)]

use std::sync::OnceLock;
use windows::core::{s, w, Interface, Result, HRESULT};
use windows::Win32::Foundation::{E_NOTIMPL, HWND};
use windows::Win32::Graphics::Direct2D::ID2D1DeviceContext;
use windows::Win32::Graphics::Direct3D11::ID3D11Device;
use windows::Win32::Graphics::DirectComposition::{
    DCompositionCreateDevice, IDCompositionDevice, IDCompositionTarget, IDCompositionVisual,
};
use windows::Win32::Graphics::Dxgi::Common::{
    DXGI_ALPHA_MODE_PREMULTIPLIED, DXGI_ALPHA_MODE_UNSPECIFIED, DXGI_FORMAT_B8G8R8A8_UNORM,
    DXGI_SAMPLE_DESC,
};
use windows::Win32::Graphics::Dxgi::{
    IDXGIDevice, IDXGIFactory2, IDXGISwapChain1, DXGI_SCALING_STRETCH,
    DXGI_SWAP_CHAIN_DESC1, DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL, DXGI_USAGE_RENDER_TARGET_OUTPUT,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::UI::WindowsAndMessaging::{WINDOW_EX_STYLE, WS_EX_NOREDIRECTIONBITMAP};

// ---------------------------------------------------------------------------
// 1. Runtime Wine detection (`crates/onni-windows/src/wine.rs`)
// ---------------------------------------------------------------------------

/// Returns `true` when running inside Wine / Proton by probing `ntdll!wine_get_version`.
/// Cached once per process; returns `false` with zero overhead on native Windows.
pub fn is_running_under_wine() -> bool {
    static IS_WINE: OnceLock<bool> = OnceLock::new();
    *IS_WINE.get_or_init(|| unsafe {
        let Ok(ntdll) = GetModuleHandleW(w!("ntdll.dll")) else {
            return false;
        };
        GetProcAddress(ntdll, s!("wine_get_version")).is_some()
    })
}

/// Checks whether DirectComposition is available (and not stubbed as `E_NOTIMPL`).
pub fn supports_direct_composition() -> bool {
    // Wine 9.x stubs both `CreateSwapChainForComposition` and `DCompositionCreateDevice`
    // with `E_NOTIMPL (0x80004001)`. Probing early prevents creating the window with
    // `WS_EX_NOREDIRECTIONBITMAP`, which requires a DComp visual to present pixels.
    if is_running_under_wine() {
        return false;
    }
    true
}

// ---------------------------------------------------------------------------
// 2. Window extended style (`crates/onni-ui/src/window.rs`)
// ---------------------------------------------------------------------------

/// Computes the `dwExStyle` for the wizard HWND.
///
/// On native Windows with DirectComposition, `WS_EX_NOREDIRECTIONBITMAP` avoids
/// allocating a GDI redirection surface. When falling back to `CreateSwapChainForHwnd`
/// (e.g. Wine / Proton), omitting `WS_EX_NOREDIRECTIONBITMAP` allows DXGI to present
/// directly into the HWND surface.
pub fn wizard_window_ex_style() -> WINDOW_EX_STYLE {
    if supports_direct_composition() {
        WS_EX_NOREDIRECTIONBITMAP
    } else {
        WINDOW_EX_STYLE(0)
    }
}

// ---------------------------------------------------------------------------
// 3. DXGI / Direct2D RenderState with HWND fallback (`crates/onni-ui/src/render.rs`)
// ---------------------------------------------------------------------------

pub struct DCompState {
    pub device: IDCompositionDevice,
    pub target: IDCompositionTarget,
    pub visual: IDCompositionVisual,
}

pub struct RenderState {
    pub d2d_context: ID2D1DeviceContext,
    pub swapchain: IDXGISwapChain1,
    /// Present when using DirectComposition on native Windows; `None` when using
    /// `CreateSwapChainForHwnd` fallback (Wine / environments without DComp).
    pub dcomp: Option<DCompState>,
    pub width: u32,
    pub height: u32,
}

/// Attempts DirectComposition (`CreateSwapChainForComposition` + `IDCompositionDevice`).
fn create_dcomp_swapchain(
    factory: &IDXGIFactory2,
    d3d_device: &ID3D11Device,
    dxgi_device: &IDXGIDevice,
    hwnd: HWND,
    width: u32,
    height: u32,
) -> Result<(IDXGISwapChain1, DCompState)> {
    let desc = DXGI_SWAP_CHAIN_DESC1 {
        Width: width.max(1),
        Height: height.max(1),
        Format: DXGI_FORMAT_B8G8R8A8_UNORM,
        Stereo: false.into(),
        SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
        BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
        BufferCount: 2,
        Scaling: DXGI_SCALING_STRETCH,
        SwapEffect: DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL,
        AlphaMode: DXGI_ALPHA_MODE_PREMULTIPLIED,
        Flags: 0,
    };

    unsafe {
        let swapchain = factory.CreateSwapChainForComposition(d3d_device, &desc, None)?;
        let device: IDCompositionDevice = DCompositionCreateDevice(dxgi_device)?;
        let target = device.CreateTargetForHwnd(hwnd, true)?;
        let visual = device.CreateVisual()?;
        visual.SetContent(&swapchain)?;
        target.SetRoot(&visual)?;
        device.Commit()?;
        Ok((swapchain, DCompState { device, target, visual }))
    }
}

/// Classic HWND presentation path (`CreateSwapChainForHwnd`), compatible with Wine 9.0+
/// and Direct2D (`ID2D1DeviceContext::CreateBitmapFromDxgiSurface`).
fn create_hwnd_swapchain(
    factory: &IDXGIFactory2,
    d3d_device: &ID3D11Device,
    hwnd: HWND,
    width: u32,
    height: u32,
) -> Result<IDXGISwapChain1> {
    let desc = DXGI_SWAP_CHAIN_DESC1 {
        Width: width.max(1),
        Height: height.max(1),
        Format: DXGI_FORMAT_B8G8R8A8_UNORM,
        Stereo: false.into(),
        SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
        BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
        BufferCount: 2,
        Scaling: DXGI_SCALING_STRETCH,
        SwapEffect: DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL,
        // NOTE: `DXGI_ALPHA_MODE_PREMULTIPLIED` is invalid for `CreateSwapChainForHwnd`;
        // `DXGI_ALPHA_MODE_UNSPECIFIED` works with both D2D1 premultiplied and ignore bitmaps.
        AlphaMode: DXGI_ALPHA_MODE_UNSPECIFIED,
        Flags: 0,
    };

    unsafe { factory.CreateSwapChainForHwnd(d3d_device, hwnd, &desc, None, None) }
}

/// Unified swapchain builder: prefers DirectComposition on native Windows and falls back
/// seamlessly to `CreateSwapChainForHwnd` on Wine or whenever `E_NOTIMPL` is returned.
pub fn create_render_state(
    factory: &IDXGIFactory2,
    d3d_device: &ID3D11Device,
    dxgi_device: &IDXGIDevice,
    d2d_context: ID2D1DeviceContext,
    hwnd: HWND,
    width: u32,
    height: u32,
) -> Result<RenderState> {
    if supports_direct_composition() {
        match create_dcomp_swapchain(factory, d3d_device, dxgi_device, hwnd, width, height) {
            Ok((swapchain, dcomp)) => {
                return Ok(RenderState {
                    d2d_context,
                    swapchain,
                    dcomp: Some(dcomp),
                    width,
                    height,
                });
            }
            Err(err) if err.code() == E_NOTIMPL => {
                // Fall through cleanly to HWND swapchain if DComp is unavailable/stubbed.
            }
            Err(err) => return Err(err),
        }
    }

    let swapchain = create_hwnd_swapchain(factory, d3d_device, hwnd, width, height)?;
    Ok(RenderState {
        d2d_context,
        swapchain,
        dcomp: None,
        width,
        height,
    })
}

// ---------------------------------------------------------------------------
// 4. Store SDDL verification compatibility (`crates/onni-windows/src/fs.rs`)
// ---------------------------------------------------------------------------

/// On native Windows, `C:\ProgramData\onni` is hardened with:
///   `O:BAD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)`
///
/// Under Wine, NTFS security descriptors are synthesized from POSIX uid/gid/mode bits:
/// `GetNamedSecurityInfoW` exposes the current Wine user SID (`S-1-5-21-*-1000`) with
/// write access because the directory is owned by the Linux user (`0750`).
///
/// Skipping only the non-admin write-ACE rejection when `is_running_under_wine()` is true
/// (while keeping full SDDL enforcement on native Windows) avoids false-positive errors:
///   "the installer store `C:\ProgramData\onni` can be changed by users other than administrators"
pub fn should_enforce_strict_ntfs_store_acl() -> bool {
    !is_running_under_wine()
}
