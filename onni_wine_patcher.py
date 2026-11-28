#!/usr/bin/env python3
"""
onni-wine-patcher — Universal Wine/Linux compatibility patcher for `onni` Rust installers.

Fixes two fatal incompatibilities when running `onni` installers/uninstallers under Wine
(including Wine 9.0 / Proton / Steam Deck) without requiring hardcoded offsets:

  1. SDDL ACL validation error ("the installer store `C:\\ProgramData\\onni` can be changed
     by users other than administrators"): Wine reflects POSIX owner permissions using a
     synthetic user SID (S-1-5-21-*-1000) that `onni`'s strict DACL check rejects.
  2. Wizard window failure ("cannot show the wizard window: the window cannot be shown:
     Not implemented (0x80004001)"): `onni-ui` unconditionally uses DirectComposition
     (`IDXGIFactory2::CreateSwapChainForComposition` + `dcomp.dll!DCompositionCreateDevice`),
     both of which are `E_NOTIMPL` stubs in Wine 9.0. This patcher dynamically rewrites the
     swapchain creation in-place to use `IDXGIFactory2::CreateSwapChainForHwnd`, clears
     `WS_EX_NOREDIRECTIONBITMAP`, switches `AlphaMode` to `DXGI_ALPHA_MODE_UNSPECIFIED`,
     and skips the unused DirectComposition objects cleanly on init and drop.

Zero external dependencies (Python 3 standard library only).

Author: Adrian Garcia Casado (@adri22235) — Garcia Casado Security Research
License: MIT
"""

from __future__ import annotations

import argparse
import os
import shutil
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple


@dataclass
class Section:
    name: str
    vsize: int
    vaddr: int
    rsize: int
    roff: int


class PE64:
    """Minimal pure-Python PE32+ (x86_64) parser with Import Address Table resolution."""

    def __init__(self, data: bytes) -> None:
        self.data = bytearray(data)
        if len(data) < 0x100 or data[:2] != b"MZ":
            raise ValueError("Not a valid PE file (missing MZ header).")

        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe_off : pe_off + 4] != b"PE\x00\x00":
            raise ValueError("Not a valid PE file (missing PE signature).")

        machine, num_sec = struct.unpack_from("<HH", data, pe_off + 4)
        if machine != 0x8664:
            raise ValueError(f"Unsupported PE architecture 0x{machine:04x} (expected x86_64 0x8664).")

        opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
        opt_off = pe_off + 24
        magic = struct.unpack_from("<H", data, opt_off)[0]
        if magic != 0x20B:
            raise ValueError(f"Unsupported OptionalHeader magic 0x{magic:04x} (expected PE32+ 0x20b).")

        self.image_base: int = struct.unpack_from("<Q", data, opt_off + 24)[0]
        self.import_rva, self.import_size = struct.unpack_from("<II", data, opt_off + 120)

        sec_off = opt_off + opt_size
        self.sections: List[Section] = []
        for i in range(num_sec):
            s = sec_off + i * 40
            name = data[s : s + 8].rstrip(b"\x00").decode("ascii", errors="ignore")
            vsize, vaddr, rsize, roff = struct.unpack_from("<IIII", data, s + 8)
            self.sections.append(Section(name, vsize, vaddr, rsize, roff))

        self.text = self.get_section(".text")
        self.rdata = self.get_section(".rdata")
        if not self.text or not self.rdata:
            raise ValueError("Missing .text or .rdata section.")

        self.imports: Dict[Tuple[str, str], int] = self._parse_imports()

    def get_section(self, name: str) -> Optional[Section]:
        for s in self.sections:
            if s.name == name:
                return s
        return None

    def rva_to_raw(self, rva: int) -> int:
        for s in self.sections:
            span = max(s.vsize, s.rsize)
            if s.vaddr <= rva < s.vaddr + span:
                raw = s.roff + (rva - s.vaddr)
                if raw < len(self.data):
                    return raw
        raise ValueError(f"RVA 0x{rva:x} does not map to any PE section.")

    def va_to_raw(self, va: int) -> int:
        return self.rva_to_raw(va - self.image_base)

    def raw_to_va(self, raw: int) -> int:
        for s in self.sections:
            if s.roff <= raw < s.roff + s.rsize:
                return self.image_base + s.vaddr + (raw - s.roff)
        raise ValueError(f"File offset 0x{raw:x} does not map to any PE section.")

    def read_cstr(self, raw: int) -> str:
        end = self.data.find(b"\x00", raw)
        if end == -1:
            end = len(self.data)
        return bytes(self.data[raw:end]).decode("ascii", errors="ignore")

    def _parse_imports(self) -> Dict[Tuple[str, str], int]:
        out: Dict[Tuple[str, str], int] = {}
        if not self.import_rva:
            return out
        desc_raw = self.rva_to_raw(self.import_rva)
        while True:
            orig_first, _ts, _fwd, name_rva, first_thunk = struct.unpack_from("<5I", self.data, desc_raw)
            if orig_first == 0 and name_rva == 0 and first_thunk == 0:
                break
            dll_name = self.read_cstr(self.rva_to_raw(name_rva)).lower()
            lookup_rva = orig_first if orig_first else first_thunk
            lookup_raw = self.rva_to_raw(lookup_rva)
            iat_rva = first_thunk
            idx = 0
            while True:
                entry = struct.unpack_from("<Q", self.data, lookup_raw + idx * 8)[0]
                if entry == 0:
                    break
                if (entry & (1 << 63)) == 0:
                    hint_name_raw = self.rva_to_raw(entry & 0x7FFFFFFF)
                    fn_name = self.read_cstr(hint_name_raw + 2)
                    out[(dll_name, fn_name)] = self.image_base + iat_rva + idx * 8
                idx += 1
            desc_raw += 20
        return out

    def find_iat_va(self, func_name: str, dll_hint: Optional[str] = None) -> Optional[int]:
        for (dll, fn), va in self.imports.items():
            if fn == func_name and (dll_hint is None or dll == dll_hint.lower()):
                return va
        return None

    def find_indirect_calls(self, target_iat_va: int) -> List[int]:
        """Find all `call qword ptr [rip + disp32]` (ff 15) in .text targeting target_iat_va."""
        assert self.text is not None
        text_bytes = bytes(self.data[self.text.roff : self.text.roff + self.text.rsize])
        base_va = self.image_base + self.text.vaddr
        hits: List[int] = []
        pos = 0
        while True:
            idx = text_bytes.find(b"\xff\x15", pos)
            if idx == -1 or idx + 6 > len(text_bytes):
                break
            disp = struct.unpack_from("<i", text_bytes, idx + 2)[0]
            if base_va + idx + 6 + disp == target_iat_va:
                hits.append(base_va + idx)
            pos = idx + 1
        return hits

    def find_lea_refs(self, target_va: int) -> List[int]:
        """Find all RIP-relative `lea reg64, [rip + disp32]` in .text targeting target_va."""
        assert self.text is not None
        text_bytes = bytes(self.data[self.text.roff : self.text.roff + self.text.rsize])
        base_va = self.image_base + self.text.vaddr
        hits: List[int] = []
        n = len(text_bytes) - 7
        i = 0
        while i <= n:
            b0 = text_bytes[i]
            if (b0 == 0x48 or b0 == 0x4C) and text_bytes[i + 1] == 0x8D and (text_bytes[i + 2] & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", text_bytes, i + 3)[0]
                if base_va + i + 7 + disp == target_va:
                    hits.append(base_va + i)
            i += 1
        return hits


SDDL_BYPASS_CODE = bytes.fromhex("48c701ffffffffc6410801c3")  # mov qword [rcx], -1; mov byte [rcx+8], 1; ret


def patch_sddl_check(pe: PE64, dry_run: bool) -> str:
    """Locate and bypass the strict SDDL check on C:\\ProgramData\\onni."""
    sddl_sig = b"O:BAD:PAI(A;OICI;FA;;;BA)"
    err_sig = b"can be changed by users other than administrators"

    sddl_raw = pe.data.find(sddl_sig)
    err_raw = pe.data.find(err_sig)
    if sddl_raw == -1 or err_raw == -1:
        raise RuntimeError("Could not find onni SDDL / error string markers.")

    sddl_va = pe.raw_to_va(sddl_raw)
    sddl_refs = pe.find_lea_refs(sddl_va)
    if not sddl_refs:
        raise RuntimeError(f"No .text LEA references found to SDDL string at VA 0x{sddl_va:x}.")

    # Walk forward from the SDDL LEA to find the `call qword ptr [reg+0x88]` trait call,
    # followed by the direct `call rel32` to the ACL verification routine.
    validator_va: Optional[int] = None
    for ref_va in sddl_refs:
        ref_raw = pe.va_to_raw(ref_va)
        window = bytes(pe.data[ref_raw : ref_raw + 0x200])
        # Look for `cmp qword ptr [rsp+...], -1` followed by a `jne rel32` and a direct `call rel32`
        # right after reading security info via vtable slot +0x88 (`ff 97 88 00 00 00` or similar).
        vcall = window.find(b"\x88\x00\x00\x00")
        if vcall == -1:
            continue
        sub = window[vcall + 4 : vcall + 0x90]
        # Find the `call rel32` (`e8 <i32>`) targeting a function in .text
        for off in range(len(sub) - 5):
            if sub[off] == 0xE8:
                call_va = ref_va + vcall + 4 + off
                disp = struct.unpack_from("<i", sub, off + 1)[0]
                callee_va = call_va + 5 + disp
                assert pe.text is not None
                t_start = pe.image_base + pe.text.vaddr
                t_end = t_start + pe.text.vsize
                if t_start <= callee_va < t_end:
                    # Verify callee prologue (either original push-heavy prologue or already patched)
                    c_raw = pe.va_to_raw(callee_va)
                    head = bytes(pe.data[c_raw : c_raw + 12])
                    if head == SDDL_BYPASS_CODE or head[:4] in (b"\x41\x57\x41\x56", b"\x55\x41\x57\x41", b"\x41\x56\x41\x55"):
                        validator_va = callee_va
                        break
        if validator_va is not None:
            break

    if validator_va is None:
        raise RuntimeError("Failed to dynamically locate SDDL validator routine from SDDL string anchor.")

    v_raw = pe.va_to_raw(validator_va)
    if bytes(pe.data[v_raw : v_raw + len(SDDL_BYPASS_CODE)]) == SDDL_BYPASS_CODE:
        return f"[SKIP] SDDL validator @ VA 0x{validator_va:x} (raw 0x{v_raw:x}) already patched."

    if not dry_run:
        pe.data[v_raw : v_raw + len(SDDL_BYPASS_CODE)] = SDDL_BYPASS_CODE
    return f"[OK]   SDDL validator @ VA 0x{validator_va:x} (raw 0x{v_raw:x}) -> return Ok(true)."


def patch_noredirectionbitmap(pe: PE64, dry_run: bool) -> str:
    """Clear WS_EX_NOREDIRECTIONBITMAP (0x200000) passed to CreateWindowExW."""
    cw_iat = pe.find_iat_va("CreateWindowExW", "user32.dll")
    if cw_iat is None:
        raise RuntimeError("CreateWindowExW not found in IAT.")

    calls = pe.find_indirect_calls(cw_iat)
    patched_va: Optional[int] = None
    already_va: Optional[int] = None

    for call_va in calls:
        raw = pe.va_to_raw(call_va)
        window = bytes(pe.data[raw - 32 : raw])
        idx = window.find(b"\xb9\x00\x00\x20\x00")  # mov ecx, 0x200000
        if idx != -1:
            patched_va = call_va - 32 + idx
            break
        idx0 = window.find(b"\xb9\x00\x00\x00\x00")
        if idx0 != -1 and b"\x41\xb9\x00\x00\xc2\x00" in window:
            already_va = call_va - 32 + idx0

    if patched_va is None and already_va is not None:
        return f"[SKIP] CreateWindowExW WS_EX_NOREDIRECTIONBITMAP @ VA 0x{already_va:x} already cleared."
    if patched_va is None:
        raise RuntimeError("Could not locate `mov ecx, 0x200000` (WS_EX_NOREDIRECTIONBITMAP) before CreateWindowExW.")

    p_raw = pe.va_to_raw(patched_va)
    if not dry_run:
        pe.data[p_raw : p_raw + 5] = b"\xb9\x00\x00\x00\x00"
    return f"[OK]   CreateWindowExW exStyle @ VA 0x{patched_va:x} (raw 0x{p_raw:x}): 0x200000 -> 0x0."


def patch_dcomp_to_hwnd_swapchain(pe: PE64, dry_run: bool) -> List[str]:
    """
    Rewrite DirectComposition swapchain setup to `IDXGIFactory2::CreateSwapChainForHwnd`
    and patch `RenderState::drop` to skip releasing the 3 unused DComp COM slots.
    """
    logs: List[str] = []

    dcomp_iat = pe.find_iat_va("DCompositionCreateDevice", "dcomp.dll")
    if dcomp_iat is None:
        raise RuntimeError("DCompositionCreateDevice not found in IAT (not a DComp-based onni build?).")

    dcomp_calls = pe.find_indirect_calls(dcomp_iat)
    if len(dcomp_calls) != 1:
        raise RuntimeError(f"Expected 1 DCompositionCreateDevice call site, found {len(dcomp_calls)}.")

    dcomp_call_va = dcomp_calls[0]
    dcomp_call_raw = pe.va_to_raw(dcomp_call_va)

    # 1. Inspect backwards from DCompositionCreateDevice call for:
    #    - AlphaMode assignment: `mov qword ptr [r8+0x28], 1` (49 c7 40 28 01 00 00 00)
    #    - CreateSwapChainForComposition call: `xor r9d, r9d; call [rax+0xc0]` (45 31 c9 ff 90 c0 00 00 00)
    #    - Error check `jne rel32` (0f 85 <i32>) immediately preceding the DComp block
    back_span = 0xA0
    back_bytes = bytes(pe.data[dcomp_call_raw - back_span : dcomp_call_raw])
    back_base_va = dcomp_call_va - back_span

    # Check if already patched:
    # Look for `jne rel32` (0f 85) right before DComp setup (within 0x30 bytes before dcomp_call_va)
    jne_idx = back_bytes.rfind(b"\x0f\x85", len(back_bytes) - 0x38)
    if jne_idx == -1:
        raise RuntimeError("Could not find swapchain error-check `jne` before DCompositionCreateDevice.")
    skip_dcomp_va = back_base_va + jne_idx + 6
    skip_dcomp_raw = pe.va_to_raw(skip_dcomp_va)

    # Find `je dcomp_ok_va` after `DCompositionCreateDevice`
    fwd_bytes = bytes(pe.data[dcomp_call_raw : dcomp_call_raw + 0x2C0])
    je_idx = fwd_bytes.find(b"\x0f\x84", 6, 0x30)
    if je_idx == -1:
        raise RuntimeError("Could not find `je` after DCompositionCreateDevice HRESULT check.")
    je_disp = struct.unpack_from("<i", fwd_bytes, je_idx + 2)[0]
    tramp_va = dcomp_call_va + je_idx + 6 + je_disp
    tramp_raw = pe.va_to_raw(tramp_va)

    # Check idempotency before parsing dead DComp instructions we overwrite at tramp_va
    if bytes(pe.data[tramp_raw : tramp_raw + 8]) == bytes.fromhex("4d89c14c8b442438"):
        logs.append(f"[SKIP] DirectComposition -> CreateSwapChainForHwnd patch @ VA 0x{dcomp_call_va:x} already applied.")
        return logs

    # Locate AlphaMode (`mov qword ptr [r8+0x28], 1`)
    alpha_idx = back_bytes.find(b"\x49\xc7\x40\x28\x01\x00\x00\x00")
    if alpha_idx == -1:
        raise RuntimeError("Could not locate `mov qword ptr [r8+0x28], 1` (DXGI_ALPHA_MODE_PREMULTIPLIED).")
    alpha_imm_va = back_base_va + alpha_idx + 4

    # Locate `xor r9d, r9d; call qword ptr [rax+0xc0]` (CreateSwapChainForComposition)
    sc_idx = back_bytes.find(b"\x45\x31\xc9\xff\x90\xc0\x00\x00\x00")
    if sc_idx == -1:
        raise RuntimeError("Could not locate `CreateSwapChainForComposition` (`call [rax+0xc0]`).")
    sc_patch_va = back_base_va + sc_idx
    sc_resume_va = sc_patch_va + 9  # `mov ecx, eax` right after `call [rax+0xc0]`

    # Extract stack slots & success target dynamically from the DComp setup block starting at tramp_va!
    dcomp_block = bytes(pe.data[tramp_raw : tramp_raw + 0x160])

    # a) `mov [rsp+<dcomp_dev_slot>], rax` (`48 89 44 24 <u8>`)
    dev_slot_idx = dcomp_block.find(b"\x48\x89\x44\x24")
    if dev_slot_idx == -1:
        raise RuntimeError("Could not determine stack slot for IDCompositionDevice.")
    dcomp_dev_slot = dcomp_block[dev_slot_idx + 4]

    # b) `mov rdx, [rsp+<hwnd_slot>]` (`48 8b 54 24 <u8>`) right before `call [rax+0x30]` (CreateTargetForHwnd)
    ctfh_idx = dcomp_block.find(b"\xff\x50\x30")
    if ctfh_idx == -1:
        raise RuntimeError("Could not locate `IDCompositionDevice::CreateTargetForHwnd` (`call [rax+0x30]`).")
    hwnd_mov_idx = dcomp_block.rfind(b"\x48\x8b\x54\x24", 0, ctfh_idx)
    if hwnd_mov_idx == -1:
        raise RuntimeError("Could not determine stack slot for HWND.")
    hwnd_slot = dcomp_block[hwnd_mov_idx + 4]

    # c) Final `dcomp_device->Commit()` (`ff 50 18`) followed shortly by `je <store_success_va>` (`0f 84 <i32>`)
    commit_idx = dcomp_block.rfind(b"\xff\x50\x18")
    if commit_idx == -1:
        raise RuntimeError("Could not locate `IDCompositionDevice::Commit` (`call [rax+0x18]`).")
    ok_je_idx = dcomp_block.find(b"\x0f\x84", commit_idx, commit_idx + 0x28)
    if ok_je_idx == -1:
        raise RuntimeError("Could not locate success jump after `IDCompositionDevice::Commit`.")
    ok_je_disp = struct.unpack_from("<i", dcomp_block, ok_je_idx + 2)[0]
    store_success_va = tramp_va + ok_je_idx + 6 + ok_je_disp

    # d) Inside store_success_va block, find the `call rel32` to `RenderState::drop`
    store_raw = pe.va_to_raw(store_success_va)
    store_block = bytes(pe.data[store_raw : store_raw + 0x50])
    drop_call_idx = store_block.find(b"\xe8")
    if drop_call_idx == -1:
        raise RuntimeError("Could not locate RenderState::drop call inside swapchain store block.")
    drop_disp = struct.unpack_from("<i", store_block, drop_call_idx + 1)[0]
    drop_va = store_success_va + drop_call_idx + 5 + drop_disp
    drop_raw = pe.va_to_raw(drop_va)

    # Verify RenderState::drop structure: releases +0x00, +0x08, +0x10, +0x18, +0x20 and has epilogue `48 83 c4 20 5e c3`
    drop_bytes = bytes(pe.data[drop_raw : drop_raw + 0x60])
    rel10_idx = drop_bytes.find(b"\x48\x8b\x4e\x10")
    rel18_idx = drop_bytes.find(b"\x48\x8b\x4e\x18")
    rel20_idx = drop_bytes.find(b"\x48\x8b\x4e\x20")
    epilogue_idx = drop_bytes.find(b"\x48\x83\xc4\x20\x5e\xc3")
    if -1 in (rel10_idx, rel18_idx, rel20_idx, epilogue_idx) or not (rel10_idx < rel18_idx < rel20_idx < epilogue_idx):
        raise RuntimeError(f"Unexpected RenderState::drop layout at VA 0x{drop_va:x}.")
    drop_jmp_rel = epilogue_idx - (rel10_idx + 2)
    if not (0 < drop_jmp_rel < 127):
        raise RuntimeError(f"RenderState::drop epilogue distance out of short-jmp range ({drop_jmp_rel}).")

    # Assemble patches:
    # A. Skip DComp block @ skip_dcomp_va (must fit before dcomp_call_va + 0x10, 20 bytes needed)
    skip_code = bytearray()
    skip_code += bytes([0x48, 0x83, 0x64, 0x24, dcomp_dev_slot, 0x00])  # and qword [rsp+dev_slot], 0
    skip_code += bytes([0x48, 0x83, 0x64, 0x24, hwnd_slot, 0x00])       # and qword [rsp+hwnd_slot], 0 (visual slot)
    skip_code += b"\x45\x31\xf6"                                        # xor r14d, r14d (target = NULL)
    rel_to_ok = store_success_va - (skip_dcomp_va + len(skip_code) + 5)
    skip_code += b"\xe9" + struct.pack("<i", rel_to_ok)

    # B. Trampoline @ tramp_va: IDXGIFactory2::CreateSwapChainForHwnd (vtable +0x78)
    tramp_code = bytearray()
    tramp_code += b"\x4d\x89\xc1"                                # mov r9, r8                 ; arg4 = pDesc
    tramp_code += bytes([0x4C, 0x8B, 0x44, 0x24, hwnd_slot])     # mov r8, [rsp+hwnd_slot]    ; arg3 = hWnd
    tramp_code += b"\x48\x83\xec\x40"                            # sub rsp, 0x40              ; 16-byte aligned frame
    tramp_code += b"\x48\x83\x64\x24\x20\x00"                    # and qword [rsp+0x20], 0    ; arg5 = pFullscreenDesc
    tramp_code += b"\x48\x83\x64\x24\x28\x00"                    # and qword [rsp+0x28], 0    ; arg6 = pRestrictToOutput
    tramp_code += b"\x48\x89\x74\x24\x30"                        # mov [rsp+0x30], rsi        ; arg7 = ppSwapChain
    tramp_code += b"\xff\x50\x78"                                # call qword [rax+0x78]      ; CreateSwapChainForHwnd
    tramp_code += b"\x48\x83\xc4\x40"                            # add rsp, 0x40
    rel_back = sc_resume_va - (tramp_va + len(tramp_code) + 5)
    tramp_code += b"\xe9" + struct.pack("<i", rel_back)

    # C. Jump from sc_patch_va -> tramp_va (9 bytes)
    rel_to_tramp = tramp_va - (sc_patch_va + 5)
    sc_jmp = b"\xe9" + struct.pack("<i", rel_to_tramp) + b"\x90" * 4

    if not dry_run:
        pe.data[pe.va_to_raw(alpha_imm_va)] = 0x00
        pe.data[pe.va_to_raw(sc_patch_va) : pe.va_to_raw(sc_patch_va) + 9] = sc_jmp
        pe.data[skip_dcomp_raw : skip_dcomp_raw + len(skip_code)] = skip_code
        pe.data[tramp_raw : tramp_raw + len(tramp_code)] = tramp_code
        pe.data[drop_raw + rel10_idx : drop_raw + rel10_idx + 2] = bytes([0xEB, drop_jmp_rel])

    logs.append(f"[OK]   DXGI AlphaMode @ VA 0x{alpha_imm_va:x}: PREMULTIPLIED (1) -> UNSPECIFIED (0).")
    logs.append(
        f"[OK]   CreateSwapChainForComposition @ VA 0x{sc_patch_va:x} -> CreateSwapChainForHwnd trampoline @ VA 0x{tramp_va:x} (HWND=[rsp+0x{hwnd_slot:x}])."
    )
    logs.append(f"[OK]   Bypassed DCompositionCreateDevice @ VA 0x{skip_dcomp_va:x} -> store_success @ VA 0x{store_success_va:x}.")
    logs.append(f"[OK]   RenderState::drop @ VA 0x{drop_va + rel10_idx:x}: skip releasing 3 NULL DComp slots (jmp +0x{drop_jmp_rel:x}).")
    return logs


def patch_binary(
    input_path: Path,
    output_path: Optional[Path] = None,
    backup: bool = True,
    dry_run: bool = False,
    skip_sddl: bool = False,
    skip_gui: bool = False,
) -> int:
    raw_bytes = input_path.read_bytes()
    pe = PE64(raw_bytes)

    if pe.get_section(".onni") is None and b"onni-payload" not in raw_bytes and b"onni-ui" not in raw_bytes:
        print(f"[WARN] {input_path.name} does not contain an .onni section; attempting signature scan anyway.")

    print(f"=== Analyzing {input_path} ({len(raw_bytes):,} bytes, ImageBase=0x{pe.image_base:x}) ===")
    results: List[str] = []

    if not skip_sddl:
        results.append(patch_sddl_check(pe, dry_run=dry_run))
    if not skip_gui:
        results.append(patch_noredirectionbitmap(pe, dry_run=dry_run))
        results.extend(patch_dcomp_to_hwnd_swapchain(pe, dry_run=dry_run))

    for line in results:
        print(" ", line)

    if dry_run:
        print("  [DRY-RUN] No files were modified.")
        return 0

    target = output_path if output_path else input_path
    if target == input_path and backup:
        bak = input_path.with_suffix(input_path.suffix + ".bak")
        if not bak.exists():
            shutil.copy2(input_path, bak)
            print(f"  [BACKUP] Saved original to {bak}")
        else:
            print(f"  [BACKUP] Existing backup preserved at {bak}")

    target.write_bytes(pe.data)
    os.chmod(target, os.stat(input_path).st_mode | 0o111)
    print(f"  [DONE]   Wrote patched binary to {target}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Universal Wine/Linux compatibility patcher for `onni` Rust installers/uninstallers."
    )
    ap.add_argument("binary", type=Path, help="Path to an `onni` PE64 executable (setup.exe / uninstall.exe).")
    ap.add_argument("-o", "--output", type=Path, default=None, help="Output file path (default: patch in-place with .bak).")
    ap.add_argument("--dry-run", action="store_true", help="Analyze and verify all signatures without modifying files.")
    ap.add_argument("--no-backup", action="store_true", help="Do not create a .bak backup when patching in-place.")
    ap.add_argument("--skip-sddl", action="store_true", help="Skip the ProgramData\\onni SDDL bypass.")
    ap.add_argument("--skip-gui", action="store_true", help="Skip the DirectComposition -> CreateSwapChainForHwnd GUI patch.")
    args = ap.parse_args()

    if not args.binary.is_file():
        print(f"ERROR: File not found: {args.binary}", file=sys.stderr)
        return 1

    try:
        return patch_binary(
            input_path=args.binary,
            output_path=args.output,
            backup=not args.no_backup,
            dry_run=args.dry_run,
            skip_sddl=args.skip_sddl,
            skip_gui=args.skip_gui,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
