# -*- coding: utf-8 -*-
"""
pe_to_features.py — 原始 PE 文件 → WAGML v3 1222 维特征向量

将 .exe/.dll 转换为训练时 VT JSON 提取器等价的特征，
100% 纯 pefile + numpy，不依赖任何外部 C 库。

用法:
  from pe_to_features import PEFeatureExtractor
  extractor = PEFeatureExtractor(dll_to_idx={...})
  feat = extractor.extract("malware.exe")  # → np.ndarray (1222,)
"""

import os, sys, struct, math, hashlib, json, traceback
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass
import numpy as np

try:
    import pefile
except ImportError:
    pefile = None

try:
    import tlsh
except ImportError:
    tlsh = None


# ===================================================================
# 常量 — 与 wagml_v3_fast.py 完全一致
# ===================================================================
KNOWN_TYPES = ["Win32", "Win64", "Win32 DLL", "Win64 DLL",
               "Win32 EXE", "Win64 EXE", "unknown"]

KNOWN_PACKERS = [
    "upx", "aspack", "themida", "vmprotect", "enigma", "mpress",
    "pecompact", "petite", "obsidium", "armadillo", "asprotect",
    "yoda", "nspack", "mew", "fsg", "kkrunchy", "packman",
    "rlpack", "exestealth", "telock", "dijun", "svkp",
]

COMMON_SECTION_NAMES = [
    ".text", ".data", ".rdata", ".bss", ".idata", ".edata",
    ".rsrc", ".reloc", ".tls", ".pdata", ".xdata", ".sdata",
    ".srdata", ".debug", ".crt", ".didat", ".00cfg", ".gehcont",
    ".gfids", ".giats", ".gljmp", ".mrdata", ".orpc", ".retplne",
    ".rtf", ".textbss", "UPX0", "UPX1", "UPX2",
    ".aspack", ".pec", ".petite", ".ccg", ".enigma1", ".enigma2",
    ".vmp0", ".vmp1", ".vmp2", ".vmp3", ".winapi", ".xor", ".xxx",
    "CODE", "DATA", "BSS", ".itext", ".itext1",
]
COMMON_LOWER = {n.lower() for n in COMMON_SECTION_NAMES}

OPT_FIELDS = [
    "magic", "major_linker_version", "minor_linker_version",
    "sizeof_code", "sizeof_initialized_data", "sizeof_uninitialized_data",
    "address_of_entrypoint", "base_of_code", "image_base",
    "section_alignment", "file_alignment",
    "major_os_version", "minor_os_version",
    "major_image_version", "minor_image_version",
    "major_subsystem_version", "minor_subsystem_version",
    "sizeof_image", "sizeof_headers", "checksum", "subsystem",
    "dll_characteristics", "sizeof_stack_reserve", "sizeof_stack_commit",
    "sizeof_heap_reserve", "sizeof_heap_commit", "loader_flags",
    "numberof_rva_and_sizes", "win32_version_value",
    "size_of_heap_reserve", "size_of_heap_commit",
]

DD_KEYS = [
    "has_imports", "has_exports", "has_resources",
    "has_debug", "has_relocations", "has_tls",
    "has_config", "has_bound_imports", "has_delay_import_descriptor",
    "has_clr_runtime_header", "has_exception", "has_security",
    "has_basereloc", "has_architecture", "has_globalptr",
    "has_load_config",
]

LOLBIN_DLLS = {"mscoree.dll", "mscorlib.dll", "clr.dll",
               "mshtml.dll", "jscript.dll", "vbscript.dll",
               "wshom.ocx", "msxml2.dll", "msxml.dll",
               "winhttp.dll", "wininet.dll", "urlmon.dll"}

SUSPICIOUS_EXPORTS = {"dllmain", "servicemain", "dllentrypoint",
                      "rundll32", "regsvr32", "dllregisterserver",
                      "dllunregisterserver", "dllinstall"}

# PE 特征位
PE_CHARACTERISTICS_BIT = {
    0x0001: "RELOCS_STRIPPED", 0x0002: "EXECUTABLE_IMAGE",
    0x0004: "LINE_NUMS_STRIPPED", 0x0008: "LOCAL_SYMS_STRIPPED",
    0x0010: "AGGRESSIVE_WS_TRIM", 0x0020: "LARGE_ADDRESS_AWARE",
    0x0040: "RESERVED", 0x0080: "BYTES_REVERSED_LO",
    0x0100: "32BIT_MACHINE", 0x0200: "DEBUG_STRIPPED",
    0x0400: "REMOVABLE_RUN_FROM_SWAP", 0x0800: "NET_RUN_FROM_SWAP",
    0x1000: "SYSTEM", 0x2000: "DLL", 0x4000: "UP_SYSTEM_ONLY",
    0x8000: "BYTES_REVERSED_HI",
}

# PE 枚举映射表 — _safe_num 和 _extract 依赖
PE_MACHINE_TYPES = {
    "IMAGE_FILE_MACHINE_I386": 0x014C,
    "IMAGE_FILE_MACHINE_AMD64": 0x8664,
    "IMAGE_FILE_MACHINE_ARM": 0x01C0,
    "IMAGE_FILE_MACHINE_ARM64": 0xAA64,
    "IMAGE_FILE_MACHINE_ARMNT": 0x01C4,
    "IMAGE_FILE_MACHINE_IA64": 0x0200,
    "IMAGE_FILE_MACHINE_M68K": 0x0268,
    "IMAGE_FILE_MACHINE_MIPS16": 0x0266,
    "IMAGE_FILE_MACHINE_MIPSFPU": 0x0366,
    "IMAGE_FILE_MACHINE_MIPSFPU16": 0x0466,
    "IMAGE_FILE_MACHINE_POWERPC": 0x01F0,
    "IMAGE_FILE_MACHINE_POWERPCFP": 0x01F1,
    "IMAGE_FILE_MACHINE_R3000": 0x0162,
    "IMAGE_FILE_MACHINE_R4000": 0x0166,
    "IMAGE_FILE_MACHINE_R10000": 0x0168,
    "IMAGE_FILE_MACHINE_SH3": 0x01A2,
    "IMAGE_FILE_MACHINE_SH4": 0x01A6,
    "IMAGE_FILE_MACHINE_THUMB": 0x01C2,
    "IMAGE_FILE_MACHINE_EBC": 0x0EBC,
    "IMAGE_FILE_MACHINE_UNKNOWN": 0x0000,
}
PE_SUBSYSTEM_TYPES = {
    "IMAGE_SUBSYSTEM_UNKNOWN": 0,
    "IMAGE_SUBSYSTEM_NATIVE": 1,
    "IMAGE_SUBSYSTEM_WINDOWS_GUI": 2,
    "IMAGE_SUBSYSTEM_WINDOWS_CUI": 3,
    "IMAGE_SUBSYSTEM_OS2_CUI": 5,
    "IMAGE_SUBSYSTEM_POSIX_CUI": 7,
    "IMAGE_SUBSYSTEM_WINDOWS_CE_GUI": 9,
    "IMAGE_SUBSYSTEM_EFI_APPLICATION": 10,
    "IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER": 11,
    "IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER": 12,
    "IMAGE_SUBSYSTEM_EFI_ROM": 13,
    "IMAGE_SUBSYSTEM_XBOX": 14,
    "IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION": 16,
}
PE_MAGIC_TYPES = {
    "PE32": 0x10B,
    "PE32+": 0x20B,
    "ROM": 0x107,
}


def _safe_num(val, default=0.0):
    """安全转换: int/float/hex-str/枚举-str → float。"""
    if isinstance(val, (int, float)):
        return float(val)
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return default
        if s.lower().startswith("0x"):
            try:
                return float(int(s, 16))
            except ValueError:
                pass
        try:
            return float(s)
        except ValueError:
            pass
        for m in [PE_MACHINE_TYPES, PE_SUBSYSTEM_TYPES, PE_MAGIC_TYPES]:
            vv = m.get(s.upper())
            if vv is not None:
                return float(vv)
        return float(hash(s) % 65536)
    return default


@dataclass
class ExtractConfig:
    """不可变特征提取配置 (可 pickle)。"""
    top_n_dlls: int = 80
    top_n_sections: int = 20
    use_byte_entropy: bool = True
    include_vt_features: bool = True
    dll_to_idx: Dict[str, int] = None  # type: ignore

    def __post_init__(self):
        if self.dll_to_idx is None:
            object.__setattr__(self, "dll_to_idx", {})


def _compute_label_from_vt(obj: dict, threshold: float, use_filter: bool) -> int:
    """基于 VT detection_ratio 计算标签。返回: 1=恶意, 0=正常, -1=灰色。"""
    dr = str(obj.get("detection_ratio", "0/0"))
    try:
        parts = dr.split("/")
        detected = float(parts[0])
        total = float(parts[1]) if len(parts) > 1 else 1.0
        ratio = detected / max(total, 1.0)
    except (ValueError, IndexError):
        ratio = 0.0
    if ratio >= threshold:
        return 1
    if ratio == 0.0:
        return 0
    return -1 if use_filter else 0


def _extract(obj: dict, cfg: ExtractConfig):
    """从 VT JSON 对象提取 1190/1222 维特征向量。纯函数, 多进程安全。"""
    try:
        import numpy as np
        F = []  # type: List[float]

        # ---- 1. Histogram (256) ----
        hist = np.array(obj.get("histogram", []) or [], dtype=np.float32)
        if hist.size < 256:
            hist = np.zeros(256, dtype=np.float32)
            if hist_raw := obj.get("histogram"):
                if isinstance(hist_raw, list) and len(hist_raw) >= 256:
                    hist = np.array(hist_raw[:256], dtype=np.float32)
        h_sum = float(hist.sum())
        hist = (hist / h_sum) if h_sum > 0 else hist
        F.extend(hist.tolist())

        # ---- 2. Byte-Entropy (512) ----
        if cfg.use_byte_entropy:
            be = obj.get("byteentropy")
            if be and isinstance(be, list) and len(be) >= 512:
                be_arr = np.array(be[:512], dtype=np.float32)
                be_max = float(np.max(be_arr))
                if be_max > 0:
                    be_arr = be_arr / be_max
                F.extend(be_arr.tolist())
            else:
                F.extend([0.0] * 512)

        # ---- 3. String Stats (22) ----
        st = obj.get("strings", {}) or {}
        F.append(float(_safe_num(st.get("numstrings", 0))))
        F.append(float(_safe_num(st.get("avlength", 0.0))))
        F.append(float(_safe_num(st.get("entropy", 0.0))))
        F.append(float(_safe_num(st.get("paths", 0))))
        F.append(float(_safe_num(st.get("urls", 0))))
        F.append(float(_safe_num(st.get("registry", 0))))
        F.append(float(_safe_num(st.get("MZ", 0))))
        pd = st.get("printabledist", []) or []
        if isinstance(pd, list) and len(pd) >= 10:
            pda = np.array(pd[:10], dtype=np.float32)
            ps = float(pda.sum())
            F.extend((pda / ps).tolist() if ps > 0 else [0.0] * 10)
        else:
            F.extend([0.0] * 10)
        ns = max(float(_safe_num(st.get("numstrings", 1))), 1.0)
        F.append(float(_safe_num(st.get("paths", 0))) / ns)
        F.append(float(_safe_num(st.get("urls", 0))) / ns)
        F.append(float(_safe_num(st.get("registry", 0))) / ns)
        F.append(float(_safe_num(st.get("MZ", 0))) / ns)
        F.append(float(_safe_num(st.get("entropy", 0.0))))

        # ---- 4. General (14) ----
        gen = obj.get("general", {}) or {}
        size = float(_safe_num(gen.get("size", 0)))
        F.append(size)
        F.append(float(np.log1p(size)))
        F.append(1.0 if size < 1024 else 0.0)
        F.append(1.0 if size < 50 * 1024 else 0.0)
        F.append(1.0 if size > 10 * 1024 * 1024 else 0.0)
        F.append(float(_safe_num(gen.get("has_debug", 0))))
        F.append(float(_safe_num(gen.get("has_relocations", 0))))
        F.append(float(_safe_num(gen.get("has_resources", 0))))
        F.append(float(_safe_num(gen.get("has_signature", 0))))
        F.append(float(_safe_num(gen.get("has_tls", 0))))
        F.append(float(_safe_num(gen.get("has_config", 0))))
        F.append(float(_safe_num(gen.get("num_symbols", 0))))
        F.append(float(_safe_num(gen.get("num_sections", 0))))
        F.append(float(_safe_num(gen.get("timestamp", 0))))

        # ---- 5. File Type One-Hot (7) ----
        ft = str(obj.get("file_type", "") or "").strip()
        for kt in KNOWN_TYPES:
            F.append(1.0 if ft.lower() == kt.lower() else 0.0)

        # ---- 6. Detection Ratio (4) — VT专有 ----
        if cfg.include_vt_features:
            dr = str(obj.get("detection_ratio", "0/0"))
            try:
                parts = dr.split("/")
                detected = float(parts[0])
                total = float(parts[1]) if len(parts) > 1 else 1.0
                F.append(detected)
                F.append(total)
                F.append(detected / max(total, 1.0))
                F.append(float(np.log1p(detected)))
            except (ValueError, IndexError):
                F.extend([0.0, 0.0, 0.0, 0.0])

        # ---- 7. Packer (22+2=24) — VT专有 ----
        if cfg.include_vt_features:
            packers = obj.get("packer", []) or []
            packer_set = set()
            if isinstance(packers, list):
                for p in packers:
                    if isinstance(p, str):
                        packer_set.add(p.lower())
                    elif isinstance(p, dict):
                        packer_set.add(str(p.get("name", "")).lower())
            F.append(float(len(packer_set)))
            for kp in KNOWN_PACKERS:
                F.append(1.0 if kp in packer_set else 0.0)
            F.append(1.0 if len(packer_set) > 0 else 0.0)

        # ---- 8. File Property (4) — VT专有 ----
        if cfg.include_vt_features:
            fp = obj.get("file_property", []) or []
            fp_list = fp if isinstance(fp, list) else []
            F.append(float(len(fp_list)))
            fp_str = " ".join(str(x).lower() for x in fp_list)
            F.append(1.0 if "signed" in fp_str else 0.0)
            F.append(1.0 if "certificate" in fp_str else 0.0)
            F.append(1.0 if "driver" in fp_str else 0.0)

        # ---- 9. TLSH (6) ----
        tlsh = str(obj.get("tlsh", "") or "")
        if len(tlsh) >= 35:
            F.append(float(len(tlsh)))
            try:
                F.append(float(ord(tlsh[0])) if tlsh[0].isprintable() else 0.0)
                F.append(float(ord(tlsh[1])) if tlsh[1].isprintable() else 0.0)
            except (IndexError, TypeError):
                F.extend([0.0, 0.0])
            try:
                F.append(float(int(tlsh[1:3], 16)) if tlsh[1:3] else 0.0)
            except (ValueError, IndexError):
                F.append(0.0)
            F.append(1.0)
            F.append(float(hash(tlsh) % 100003) / 100003.0)
        else:
            F.extend([0.0] * 6)

        # ---- 10. Header COFF (10) ----
        coff = (obj.get("header", {}) or {}).get("coff", {}) or {}
        F.append(_safe_num(coff.get("machine", 0)))
        F.append(_safe_num(coff.get("timestamp", 0)))
        ch = int(_safe_num(coff.get("characteristics", 0)))
        F.append(1.0 if ch & 0x0002 else 0.0)
        F.append(1.0 if ch & 0x0020 else 0.0)
        F.append(1.0 if ch & 0x0100 else 0.0)
        F.append(1.0 if ch & 0x2000 else 0.0)
        F.append(1.0 if ch & 0x4000 else 0.0)
        F.append(1.0 if ch & 0x0001 else 0.0)
        F.append(1.0 if ch & 0x0004 else 0.0)
        F.append(float(ch % 65536))

        # ---- 11. Header Optional (31) ----
        opt = (obj.get("header", {}) or {}).get("optional", {}) or {}
        for field in OPT_FIELDS:
            F.append(_safe_num(opt.get(field, 0)))

        # ---- 12. Data Directories (16) ----
        dd = obj.get("datadirectories", {}) or {}
        if isinstance(dd, list):
            dd = {f"has_imports": 1 if len(dd) > 0 else 0}
        for k in DD_KEYS:
            F.append(float(_safe_num(dd.get(k, 0))))

        # ---- 13. Exports (6) ----
        exports = obj.get("exports", []) or []
        exp_list = exports if isinstance(exports, list) else []
        F.append(float(len(exp_list)))
        F.append(1.0 if len(exp_list) > 0 else 0.0)
        F.append(float(np.log1p(len(exp_list))))
        exp_lower = {e.lower() for e in exp_list if isinstance(e, str)}
        F.append(float(len(exp_lower & SUSPICIOUS_EXPORTS)))
        fwd = sum(1 for e in exp_list if isinstance(e, str) and "." in e)
        F.append(float(fwd))
        F.append(float(fwd) / max(len(exp_list), 1.0))

        # ---- 14. DLL Presence (80) ----
        imports = obj.get("imports", {}) or {}
        dll_flags = np.zeros(cfg.top_n_dlls, dtype=np.float32)
        total_funcs = 0
        dll_count = 0
        for dll_name, funcs in imports.items():
            idx = cfg.dll_to_idx.get(dll_name.lower())
            if idx is not None and idx < cfg.top_n_dlls:
                dll_flags[idx] = 1.0
            dll_count += 1
            if isinstance(funcs, list):
                total_funcs += len(funcs)
        F.extend(dll_flags.tolist())

        # ---- 15. Import Aggregates (6) ----
        F.append(float(dll_count))
        F.append(float(total_funcs))
        F.append(float(total_funcs) / max(dll_count, 1.0))
        F.append(float(np.log1p(total_funcs)))
        F.append(float(np.log1p(dll_count)))
        lolbin_found = sum(1 for d in imports if d.lower() in LOLBIN_DLLS)
        F.append(float(lolbin_found))

        # ---- 16. Section Aggregates (60) ----
        section_raw = obj.get("section", {}) or {}
        if isinstance(section_raw, dict):
            sections = section_raw.get("sections", []) or []
        elif isinstance(section_raw, list):
            sections = section_raw
        else:
            sections = []
        if not sections:
            F.extend([0.0] * 60)
        else:
            _sizes = [float(_safe_num(s.get("size", 0))) for s in sections]
            _vsizes = [float(_safe_num(s.get("vsize", 0))) for s in sections]
            _entropies = [float(_safe_num(s.get("entropy", 0.0))) for s in sections]
            sizes = np.array(_sizes, dtype=np.float64)
            vsizes = np.array(_vsizes, dtype=np.float64)
            entropies = np.array(_entropies, dtype=np.float64)
            for arr in [sizes, vsizes, entropies]:
                if len(arr) > 0:
                    F.append(float(np.sum(arr)))
                    F.append(float(np.mean(arr)))
                    F.append(float(np.std(arr)))
                    F.append(float(np.median(arr)))
                    F.append(float(np.max(arr)))
                    F.append(float(np.min(arr)))
                    F.append(float(np.percentile(arr, 25)))
                    F.append(float(np.percentile(arr, 75)))
                else:
                    F.extend([0.0] * 8)
            ratios = []
            for s in sections:
                vs = max(float(_safe_num(s.get("vsize", 0))), 0.0)
                sz = max(float(_safe_num(s.get("size", 0))), 0.0)
                if vs > 0:
                    ratios.append(sz / vs)
            if ratios:
                ra = np.array(ratios, dtype=np.float64)
                F.append(float(np.mean(ra)))
                F.append(float(np.std(ra)))
                F.append(float(np.max(ra)))
                F.append(float(np.min(ra)))
            else:
                F.extend([0.0] * 4)
            exe = writ = read = 0
            for s in sections:
                ps = " ".join(s.get("props", [])).upper()
                if "EXECUTE" in ps: exe += 1
                if "WRITE" in ps: writ += 1
                if "READ" in ps: read += 1
            F.append(float(exe))
            F.append(float(writ))
            F.append(float(read))
            F.append(1.0 if exe > 0 and writ > 0 else 0.0)
            F.append(float(len(sections)))
            if len(entropies) > 0 and sizes.sum() > 0:
                F.append(float(np.sum(entropies * (sizes / float(sizes.sum())))))
            else:
                F.append(0.0)
            name_hashes = [float(hash(s.get("name", "")) % 10007) for s in sections]
            if name_hashes:
                F.append(float(np.mean(name_hashes)))
                F.append(float(np.std(name_hashes)))
            else:
                F.extend([0.0, 0.0])
            uncommon = sum(1 for s in sections
                           if s.get("name", "").lower() not in COMMON_LOWER)
            F.append(float(uncommon))
            overlay = sum(1 for s in sections
                          if float(_safe_num(s.get("size", 0))) >
                             float(_safe_num(s.get("vsize", 0))) * 1.5)
            F.append(float(overlay))
            high_ent = sum(1 for e in entropies if e > 7.0)
            F.append(float(high_ent))
            empty_name = sum(1 for s in sections if not s.get("name", "").strip())
            F.append(float(empty_name))
            declared = float(_safe_num((obj.get("general", {}) or {}).get(
                "num_sections", len(sections))))
            F.append(float(len(sections)) - declared)
            F.extend([0.0] * (60 - 41))

        # ---- 17. Per-Section (top_n_sections × 7) ----
        for i in range(cfg.top_n_sections):
            if i < len(sections):
                s = sections[i]
                F.append(float(_safe_num(s.get("size", 0))))
                F.append(float(_safe_num(s.get("vsize", 0))))
                F.append(float(_safe_num(s.get("entropy", 0.0))))
                ps = " ".join(s.get("props", [])).upper()
                F.append(1.0 if "EXECUTE" in ps else 0.0)
                F.append(1.0 if "WRITE" in ps else 0.0)
                F.append(1.0 if "READ" in ps else 0.0)
                name = s.get("name", "").lower()
                F.append(1.0 if name in COMMON_LOWER else 0.0)
            else:
                F.extend([0.0] * 7)

        # ---- 18. Derived Ratios (24) ----
        sz = max(size, 1.0)
        ep_val = float(_safe_num(opt.get("address_of_entrypoint", 0)))
        si_val = max(float(_safe_num(opt.get("sizeof_image", 1))), 1.0)
        sc_val = float(_safe_num(opt.get("sizeof_code", 0)))
        ns_sec = max(float(_safe_num(gen.get("num_sections", 1))), 1.0)
        F.append(ep_val / si_val)
        F.append(sc_val / si_val)
        F.append(float(len(sections)) / ns_sec)
        F.append(float(total_funcs) / sz)
        F.append(float(dll_count) / sz)
        rsrc_ent = text_ent = 0.0
        for s in sections:
            nm = s.get("name", "").lower()
            if ".rsrc" in nm:
                rsrc_ent = float(_safe_num(s.get("entropy", 0.0)))
            if nm in (".text", ".code", "code", "upx0", "upx1"):
                text_ent = float(_safe_num(s.get("entropy", 0.0)))
        F.append(rsrc_ent)
        F.append(text_ent)
        F.append(1.0 if obj.get("behavior") else 0.0)
        F.append(float(len(obj.get("behavior", []) or [])))
        is_64bit = 1.0 if ft.lower() in ("win64", "win64 dll", "win64 exe") else 0.0
        F.append(is_64bit)
        F.append(float(np.var(hist)))
        F.extend([0.0] * 13)  # 未使用 padding

        # ---- 19. Interaction Features (30) ----
        _nsec = float(len(sections))
        _addr_ratio = ep_val / max(si_val, 1.0)
        _code_ratio = sc_val / max(si_val, 1.0)
        _log_size = float(np.log1p(size))
        _fpd = total_funcs / max(dll_count, 1.0)
        _exe_cnt = float(sum(1 for s in sections if "EXECUTE" in " ".join(s.get("props", [])).upper()))
        _writ_cnt = float(sum(1 for s in sections if "WRITE" in " ".join(s.get("props", [])).upper()))
        _rwx = 1.0 if _exe_cnt > 0 and _writ_cnt > 0 else 0.0
        _sec_ent_mean = float(np.mean(entropies)) if len(entropies) > 0 else 0.0
        _sec_ent_std = float(np.std(entropies)) if len(entropies) > 0 else 0.0
        _sec_ent_max = float(np.max(entropies)) if len(entropies) > 0 else 0.0
        _sec_size_max = float(np.max(sizes)) if len(sizes) > 0 else 0.0
        _has_sig = float(_safe_num(gen.get("has_signature", 0)))
        _has_dbg = float(_safe_num(gen.get("has_debug", 0)))
        _has_tls_f = float(_safe_num(gen.get("has_tls", 0)))
        _has_rsrc = float(_safe_num(gen.get("has_resources", 0)))
        _num_sym = float(_safe_num(gen.get("num_symbols", 0)))
        _uncommon = float(sum(1 for s in sections if s.get("name", "").lower() not in COMMON_LOWER))
        _overlay_cnt = float(sum(1 for s in sections if _safe_num(s.get("size", 0)) > _safe_num(s.get("vsize", 0)) * 1.5))
        _high_ent_cnt = float(sum(1 for e in entropies if e > 7.0))
        _empty_cnt = float(sum(1 for s in sections if not s.get("name", "").strip()))
        _weighted_ent = float(np.sum(entropies * (sizes / float(sizes.sum())))) if len(entropies) > 0 and sizes.sum() > 0 else 0.0
        _exp_cnt = float(len(exp_list))
        _lolbin = float(lolbin_found)
        F.append(_addr_ratio * _sec_ent_std)
        F.append(_code_ratio * _sec_ent_mean)
        F.append(_addr_ratio * total_funcs)
        F.append(_code_ratio * _has_sig)
        F.append(rsrc_ent * text_ent)
        F.append(_nsec * dll_count)
        F.append(_nsec * total_funcs)
        F.append(_exe_cnt * dll_count)
        F.append(_writ_cnt * _has_sig)
        F.append(_rwx * _log_size)
        F.append(_nsec * _uncommon)
        F.append(_sec_ent_max * _has_dbg)
        F.append(_sec_ent_std * _has_tls_f)
        F.append(_weighted_ent * _addr_ratio)
        F.append(_overlay_cnt * _has_sig)
        F.append(_high_ent_cnt * _empty_cnt)
        F.append(dll_count * _lolbin)
        F.append(float(np.log1p(total_funcs)) * _num_sym)
        F.append(_has_sig * _has_tls_f * _has_dbg)
        F.append(_has_rsrc * text_ent)
        F.append(float(np.var(hist)) * _sec_ent_max)
        F.append(is_64bit * _addr_ratio)
        F.append(_sec_size_max / max(size, 1.0))
        F.append(_log_size * _nsec)
        F.append(_fpd * dll_count)
        F.append(_has_sig * _has_tls_f)
        F.append(_high_ent_cnt / max(_nsec, 1.0))
        F.append(_uncommon / max(_nsec, 1.0))
        F.append(_exp_cnt * _has_sig)
        F.append(float(len(exp_lower & SUSPICIOUS_EXPORTS)))

        arr = np.array(F, dtype=np.float32)
        arr = np.nan_to_num(arr, nan=0.0, posinf=1e6, neginf=-1e6)
        return arr
    except Exception:
        return None


# ===================================================================
# 实用函数
# ===================================================================
def _compute_entropy(data: bytes) -> float:
    """香农熵。"""
    if not data:
        return 0.0
    counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    probs = counts.astype(np.float64) / len(data)
    probs = probs[probs > 0]
    return float(-np.sum(probs * np.log2(probs)))


def _compute_byte_entropy_histogram(raw: bytes) -> np.ndarray:
    """
    计算字节-熵二维直方图 → 512 维特征。
    策略: 滑动窗口 256 字节, stride 128,
    对每个窗口计算熵，按字节值累计加权熵。
    输出: hist(256) + ent_weighted(256) = 512
    """
    if len(raw) == 0:
        return np.zeros(512, dtype=np.float32)

    hist = np.zeros(256, dtype=np.float64)
    ent_weighted = np.zeros(256, dtype=np.float64)

    window_size = 256
    stride = 128
    for start in range(0, max(1, len(raw) - window_size + 1), stride):
        window = raw[start:start + window_size]
        entropy = _compute_entropy(window)
        for b in window:
            hist[b] += 1.0
            ent_weighted[b] += entropy

    result = np.concatenate([hist, ent_weighted]).astype(np.float32)
    rmax = float(np.max(result))
    if rmax > 0:
        result /= rmax
    return result


def _extract_strings(raw: bytes, min_len: int = 4) -> List[bytes]:
    """从字节流提取可打印字符串。"""
    result = []
    current = bytearray()
    for b in raw:
        if 32 <= b <= 126:
            current.append(b)
        else:
            if len(current) >= min_len:
                result.append(bytes(current))
            current = bytearray()
    if len(current) >= min_len:
        result.append(bytes(current))
    return result


def _is_packer_section(name: str) -> bool:
    """检查节名是否暗示加壳。"""
    name_lower = name.lower().strip(".")
    packer_names = {
        "upx0", "upx1", "upx2", "upx3",
        ".aspack", ".pec", ".petite", ".ccg",
        ".enigma1", ".enigma2", ".vmp0", ".vmp1", ".vmp2", ".vmp3",
        ".mackt", ".winapi", ".xor", ".xxx", ".y0da",
        "pack", "code", ".segon"
    }
    return name_lower in packer_names or any(
        p in name_lower for p in ["upx", "aspack", "vmp", "enigma"]
    )


# ===================================================================
# 主提取器
# ===================================================================
class PEFeatureExtractor:
    """从原始 PE 文件提取 WAGML v3 1222 维特征。"""

    def __init__(self, dll_to_idx: Optional[Dict[str, int]] = None,
                 top_n_sections: int = 20):
        self.dll_to_idx = dll_to_idx or {}
        self.top_n_dlls = max(self.dll_to_idx.values()) + 1 if self.dll_to_idx else 80
        self.top_n_sections = top_n_sections

    def extract(self, file_path: str) -> Optional[np.ndarray]:
        """从 PE 文件提取 1190 维纯 PE 特征向量。"""
        try:
            with open(file_path, "rb") as fh:
                raw = fh.read()
            return self._extract_from_bytes(raw)
        except Exception as e:
            sys.stderr.write(f"[ERR] {os.path.basename(file_path)}: {e}\n")
            return None

    def _extract_from_bytes(self, raw: bytes) -> Optional[np.ndarray]:
        """核心提取逻辑。"""
        if pefile is None:
            raise ImportError("pefile is required: pip install pefile")

        try:
            pe = pefile.PE(data=raw, fast_load=False)
        except pefile.PEFormatError:
            return None

        try:
            F: List[float] = []

            # ---- 1. Histogram (256) ----
            hist = np.bincount(
                np.frombuffer(raw, dtype=np.uint8), minlength=256
            ).astype(np.float32)
            h_sum = float(hist.sum())
            hist = (hist / h_sum) if h_sum > 0 else hist
            F.extend(hist.tolist())

            # ---- 2. Byte-Entropy (512) ----
            be_hist = _compute_byte_entropy_histogram(raw)
            F.extend(be_hist.tolist())

            # ---- 3. String Stats (22) ----
            strings = _extract_strings(raw)
            numstrings = len(strings)
            avlength = float(np.mean([len(s) for s in strings])) if strings else 0.0

            # Count patterns
            paths = sum(1 for s in strings if b"\\" in s or b"/" in s)
            urls = sum(1 for s in strings if b"http" in s.lower() or b"www." in s.lower())
            registry = sum(1 for s in strings if b"HKEY" in s or b"SOFTWARE" in s)
            mz_count = sum(1 for s in strings if b"MZ" in s)

            F.append(float(numstrings))
            F.append(float(avlength))

            # String entropy across all strings
            if strings:
                all_str = b"".join(strings)
                str_ent = _compute_entropy(all_str)
            else:
                str_ent = 0.0
            F.append(float(str_ent))
            F.append(float(paths))
            F.append(float(urls))
            F.append(float(registry))
            F.append(float(mz_count))

            # Printable distribution (top 10 chars)
            printable = bytes(b for b in raw if 32 <= b <= 126)
            pd_hist = np.bincount(
                np.frombuffer(printable, dtype=np.uint8) - 32,
                minlength=95
            ).astype(np.float32)
            # Reduce 95 → 10 by grouping
            pd_grouped = np.zeros(10, dtype=np.float32)
            if pd_hist.sum() > 0:
                for i in range(10):
                    start = (i * 95) // 10
                    end = ((i + 1) * 95) // 10
                    pd_grouped[i] = float(pd_hist[start:end].sum())
            pd_grouped = pd_grouped / max(float(pd_grouped.sum()), 1.0)
            F.extend(pd_grouped.tolist())

            ns = max(float(numstrings), 1.0)
            F.append(float(paths) / ns)
            F.append(float(urls) / ns)
            F.append(float(registry) / ns)
            F.append(float(mz_count) / ns)
            F.append(float(str_ent))

            # ---- 4. General (14) ----
            size = float(len(raw))
            F.append(size)
            F.append(float(np.log1p(size)))
            F.append(1.0 if size < 1024 else 0.0)
            F.append(1.0 if size < 50 * 1024 else 0.0)
            F.append(1.0 if size > 10 * 1024 * 1024 else 0.0)

            # PE flags
            has_debug = 1.0 if hasattr(pe, "DIRECTORY_ENTRY_DEBUG") and pe.DIRECTORY_ENTRY_DEBUG else 0.0
            has_relocs = 1.0 if hasattr(pe, "DIRECTORY_ENTRY_BASERELOC") and pe.DIRECTORY_ENTRY_BASERELOC else 0.0
            has_resources = 1.0 if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE") and pe.DIRECTORY_ENTRY_RESOURCE else 0.0
            has_tls = 1.0 if hasattr(pe, "DIRECTORY_ENTRY_TLS") and pe.DIRECTORY_ENTRY_TLS else 0.0
            has_config = 1.0 if hasattr(pe, "DIRECTORY_ENTRY_LOAD_CONFIG") and pe.DIRECTORY_ENTRY_LOAD_CONFIG else 0.0

            # Signature: check if PE has a security/signature directory
            has_sig = 1.0 if (hasattr(pe, "OPTIONAL_HEADER") and
                              hasattr(pe.OPTIONAL_HEADER, "DATA_DIRECTORY") and
                              len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 4 and
                              pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size > 0) else 0.0

            # Export symbols
            num_symbols = 0.0
            if hasattr(pe, "DIRECTORY_ENTRY_EXPORT") and pe.DIRECTORY_ENTRY_EXPORT:
                num_symbols = float(len(pe.DIRECTORY_ENTRY_EXPORT.symbols))

            num_sections = float(len(pe.sections))
            timestamp = float(getattr(pe.FILE_HEADER, "TimeDateStamp", 0))

            F.append(has_debug)
            F.append(has_relocs)
            F.append(has_resources)
            F.append(has_sig)
            F.append(has_tls)
            F.append(has_config)
            F.append(num_symbols)
            F.append(num_sections)
            F.append(timestamp)

            # ---- 5. File Type One-Hot (7) ----
            is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
            magic = getattr(pe.OPTIONAL_HEADER, "Magic", 0)
            is_64 = magic == 0x20B
            if is_64:
                ft = "Win64 DLL" if is_dll else "Win64 EXE"
            else:
                ft = "Win32 DLL" if is_dll else "Win32 EXE"
            for kt in KNOWN_TYPES:
                F.append(1.0 if ft.lower() == kt.lower() else 0.0)

            # ---- 6-8. Detection Ratio(4) + Packer(24) + File Property(4) — 跳过 ----
            # (include_vt_features=False, 32 dims removed, matched with training)

            # ---- 9. TLSH (6) ----
            if tlsh is not None:
                try:
                    tlsh_val = tlsh.hash(raw)
                    if len(tlsh_val) >= 35:
                        F.append(float(len(tlsh_val)))
                        F.append(float(ord(tlsh_val[0])))
                        F.append(float(ord(tlsh_val[1])))
                        try:
                            F.append(float(int(tlsh_val[1:3], 16)))
                        except ValueError:
                            F.append(0.0)
                        F.append(1.0)
                        F.append(float(hash(tlsh_val) % 100003) / 100003.0)
                    else:
                        F.extend([0.0] * 6)
                except Exception:
                    F.extend([0.0] * 6)
            else:
                # TLSH 不可用时的替代: 文件哈希
                md5_val = hashlib.md5(raw).hexdigest()
                sha_val = hashlib.sha256(raw).hexdigest()
                F.append(32.0)  # md5 length
                F.append(float(ord(md5_val[0])))
                F.append(float(ord(md5_val[1])))
                try:
                    F.append(float(int(md5_val[1:3], 16)))
                except ValueError:
                    F.append(0.0)
                F.append(0.0)  # 不是真正的 TLSH
                F.append(float(hash(sha_val) % 100003) / 100003.0)

            # ---- 10. Header COFF (10) ----
            ch = pe.FILE_HEADER.Characteristics
            F.append(float(pe.FILE_HEADER.Machine))
            F.append(float(timestamp))
            F.append(1.0 if ch & 0x0002 else 0.0)
            F.append(1.0 if ch & 0x0020 else 0.0)
            F.append(1.0 if ch & 0x0100 else 0.0)
            F.append(1.0 if ch & 0x2000 else 0.0)
            F.append(1.0 if ch & 0x4000 else 0.0)
            F.append(1.0 if ch & 0x0001 else 0.0)
            F.append(1.0 if ch & 0x0004 else 0.0)
            F.append(float(ch % 65536))

            # ---- 11. Header Optional (31) ----
            oh = pe.OPTIONAL_HEADER
            opt_map = {
                "magic": getattr(oh, "Magic", 0),
                "major_linker_version": getattr(oh, "MajorLinkerVersion", 0),
                "minor_linker_version": getattr(oh, "MinorLinkerVersion", 0),
                "sizeof_code": getattr(oh, "SizeOfCode", 0),
                "sizeof_initialized_data": getattr(oh, "SizeOfInitializedData", 0),
                "sizeof_uninitialized_data": getattr(oh, "SizeOfUninitializedData", 0),
                "address_of_entrypoint": getattr(oh, "AddressOfEntryPoint", 0),
                "base_of_code": getattr(oh, "BaseOfCode", 0),
                "image_base": getattr(oh, "ImageBase", 0),
                "section_alignment": getattr(oh, "SectionAlignment", 0),
                "file_alignment": getattr(oh, "FileAlignment", 0),
                "major_os_version": getattr(oh, "MajorOperatingSystemVersion", 0),
                "minor_os_version": getattr(oh, "MinorOperatingSystemVersion", 0),
                "major_image_version": getattr(oh, "MajorImageVersion", 0),
                "minor_image_version": getattr(oh, "MinorImageVersion", 0),
                "major_subsystem_version": getattr(oh, "MajorSubsystemVersion", 0),
                "minor_subsystem_version": getattr(oh, "MinorSubsystemVersion", 0),
                "sizeof_image": getattr(oh, "SizeOfImage", 0),
                "sizeof_headers": getattr(oh, "SizeOfHeaders", 0),
                "checksum": getattr(oh, "CheckSum", 0),
                "subsystem": getattr(oh, "Subsystem", 0),
                "dll_characteristics": getattr(oh, "DllCharacteristics", 0),
                "sizeof_stack_reserve": getattr(oh, "SizeOfStackReserve", 0),
                "sizeof_stack_commit": getattr(oh, "SizeOfStackCommit", 0),
                "sizeof_heap_reserve": getattr(oh, "SizeOfHeapReserve", 0),
                "sizeof_heap_commit": getattr(oh, "SizeOfHeapCommit", 0),
                "loader_flags": getattr(oh, "LoaderFlags", 0),
                "numberof_rva_and_sizes": getattr(oh, "NumberOfRvaAndSizes", 0),
                "win32_version_value": 0,
                "size_of_heap_reserve": getattr(oh, "SizeOfHeapReserve", 0),
                "size_of_heap_commit": getattr(oh, "SizeOfHeapCommit", 0),
            }
            for field in OPT_FIELDS:
                F.append(float(opt_map.get(field, 0)))

            # ---- 12. Data Directories (16) ----
            dd_map = {}
            if hasattr(oh, "DATA_DIRECTORY"):
                dd_names = [
                    "has_imports", "has_exports", "has_resources", "has_security",
                    "has_relocations", "has_debug", "has_tls", "has_config",
                    "has_bound_imports", "has_delay_import_descriptor",
                    "has_clr_runtime_header", "has_exception", "has_basereloc",
                    "has_architecture", "has_globalptr", "has_load_config"
                ]
                for i, dd_name in enumerate(dd_names):
                    if i < len(oh.DATA_DIRECTORY):
                        dd_map[dd_name] = 1.0 if (
                            oh.DATA_DIRECTORY[i].VirtualAddress != 0 and
                            oh.DATA_DIRECTORY[i].Size != 0
                        ) else 0.0
                    else:
                        dd_map[dd_name] = 0.0
            for k in DD_KEYS:
                F.append(float(dd_map.get(k, 0.0)))

            # ---- 13. Exports (6) ----
            exp_names = []
            if hasattr(pe, "DIRECTORY_ENTRY_EXPORT") and pe.DIRECTORY_ENTRY_EXPORT:
                for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                    if exp.name:
                        exp_names.append(exp.name.decode("utf-8", errors="replace"))
            exp_lower = {e.lower() for e in exp_names}
            F.append(float(len(exp_names)))
            F.append(1.0 if len(exp_names) > 0 else 0.0)
            F.append(float(np.log1p(len(exp_names))))
            F.append(float(len(exp_lower & SUSPICIOUS_EXPORTS)))
            fwd = sum(1 for e in exp_names if "." in e)
            F.append(float(fwd))
            F.append(float(fwd) / max(len(exp_names), 1.0))

            # ---- 14. DLL Presence (80) + Import Aggregates ----
            dll_flags = np.zeros(self.top_n_dlls, dtype=np.float32)
            total_funcs = 0
            dll_count = 0
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT") and pe.DIRECTORY_ENTRY_IMPORT:
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll_name = entry.dll.decode("utf-8", errors="replace").lower()
                    func_count = len(entry.imports) if entry.imports else 0
                    idx = self.dll_to_idx.get(dll_name)
                    if idx is not None and idx < self.top_n_dlls:
                        dll_flags[idx] = 1.0
                    dll_count += 1
                    total_funcs += func_count
            F.extend(dll_flags.tolist())

            # ---- 15. Import Aggregates (6) ----
            F.append(float(dll_count))
            F.append(float(total_funcs))
            F.append(float(total_funcs) / max(dll_count, 1.0))
            F.append(float(np.log1p(total_funcs)))
            F.append(float(np.log1p(dll_count)))
            lolbin_found = 0
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT") and pe.DIRECTORY_ENTRY_IMPORT:
                lolbin_found = sum(
                    1 for entry in pe.DIRECTORY_ENTRY_IMPORT
                    if entry.dll.decode("utf-8", errors="replace").lower() in LOLBIN_DLLS
                )
            F.append(float(lolbin_found))

            # ---- 16 / 17. Section 特征 ----
            sections_data = []
            for sec in pe.sections:
                sec_data = sec.get_data()
                sec_name = sec.Name.decode("utf-8", errors="replace").rstrip("\x00")
                sec_entropy = _compute_entropy(sec_data) if sec_data else 0.0
                sec_props = []
                characteristics = sec.Characteristics
                if characteristics & 0x20000000:
                    sec_props.append("EXECUTE")
                if characteristics & 0x80000000:
                    sec_props.append("WRITE")
                if characteristics & 0x40000000:
                    sec_props.append("READ")
                sections_data.append({
                    "name": sec_name,
                    "size": float(sec.SizeOfRawData),
                    "vsize": float(sec.Misc_VirtualSize),
                    "entropy": sec_entropy,
                    "props": sec_props,
                })

            # ---- Section Aggregates (60) ----
            if not sections_data:
                F.extend([0.0] * 60)
            else:
                sizes = np.array([s["size"] for s in sections_data], dtype=np.float64)
                vsizes = np.array([s["vsize"] for s in sections_data], dtype=np.float64)
                entropies = np.array([s["entropy"] for s in sections_data], dtype=np.float64)

                for arr in [sizes, vsizes, entropies]:
                    if len(arr) > 0:
                        F.append(float(np.sum(arr)))
                        F.append(float(np.mean(arr)))
                        F.append(float(np.std(arr)))
                        F.append(float(np.median(arr)))
                        F.append(float(np.max(arr)))
                        F.append(float(np.min(arr)))
                        F.append(float(np.percentile(arr, 25)))
                        F.append(float(np.percentile(arr, 75)))
                    else:
                        F.extend([0.0] * 8)
                # 24

                ratios = []
                for s in sections_data:
                    vs = max(s["vsize"], 0.0)
                    sz = max(s["size"], 0.0)
                    if vs > 0:
                        ratios.append(sz / vs)
                if ratios:
                    ra = np.array(ratios, dtype=np.float64)
                    F.append(float(np.mean(ra)))
                    F.append(float(np.std(ra)))
                    F.append(float(np.max(ra)))
                    F.append(float(np.min(ra)))
                else:
                    F.extend([0.0] * 4)
                # 28

                exe = sum(1 for s in sections_data if "EXECUTE" in s["props"])
                writ = sum(1 for s in sections_data if "WRITE" in s["props"])
                read = sum(1 for s in sections_data if "READ" in s["props"])
                F.append(float(exe))
                F.append(float(writ))
                F.append(float(read))
                F.append(1.0 if exe > 0 and writ > 0 else 0.0)
                F.append(float(len(sections_data)))
                # 33

                if len(entropies) > 0 and sizes.sum() > 0:
                    F.append(float(np.sum(entropies * (sizes / float(sizes.sum())))))
                else:
                    F.append(0.0)
                # 34

                name_hashes = [float(hash(s["name"]) % 10007) for s in sections_data]
                if name_hashes:
                    F.append(float(np.mean(name_hashes)))
                    F.append(float(np.std(name_hashes)))
                else:
                    F.extend([0.0, 0.0])
                # 36

                uncommon = sum(1 for s in sections_data
                               if s["name"].lower() not in COMMON_LOWER)
                F.append(float(uncommon))
                # 37

                overlay = sum(1 for s in sections_data
                              if s["size"] > s["vsize"] * 1.5)
                F.append(float(overlay))
                # 38

                high_ent = sum(1 for e in entropies if e > 7.0)
                F.append(float(high_ent))
                # 39

                empty_name = sum(1 for s in sections_data if not s["name"].strip())
                F.append(float(empty_name))
                # 40

                declared = float(len(sections_data))
                F.append(float(len(sections_data)) - declared)
                # 41

                F.extend([0.0] * (60 - 41))

            # ---- Per-Section (top_n_sections × 7) ----
            for i in range(self.top_n_sections):
                if i < len(sections_data):
                    s = sections_data[i]
                    F.append(s["size"])
                    F.append(s["vsize"])
                    F.append(s["entropy"])
                    F.append(1.0 if "EXECUTE" in s["props"] else 0.0)
                    F.append(1.0 if "WRITE" in s["props"] else 0.0)
                    F.append(1.0 if "READ" in s["props"] else 0.0)
                    F.append(1.0 if s["name"].lower() in COMMON_LOWER else 0.0)
                else:
                    F.extend([0.0] * 7)

            # ---- 18. Derived Ratios (24) ----
            sz = max(float(len(raw)), 1.0)
            ep_val = float(getattr(oh, "AddressOfEntryPoint", 0))
            si_val = max(float(getattr(oh, "SizeOfImage", 1)), 1.0)
            sc_val = float(getattr(oh, "SizeOfCode", 0))
            ns_sec = max(float(len(sections_data)), 1.0)

            F.append(ep_val / si_val)
            F.append(sc_val / si_val)
            F.append(float(len(sections_data)) / ns_sec)
            F.append(float(total_funcs) / sz)
            F.append(float(dll_count) / sz)

            rsrc_ent = text_ent = 0.0
            for s in sections_data:
                nm = s["name"].lower()
                if ".rsrc" in nm:
                    rsrc_ent = s["entropy"]
                if nm in (".text", ".code", "code", "upx0", "upx1"):
                    text_ent = s["entropy"]
            F.append(rsrc_ent)
            F.append(text_ent)

            F.append(0.0)  # has_behavior
            F.append(0.0)  # num_behavior
            F.append(1.0 if is_64 else 0.0)
            F.append(float(np.var(hist)))
            F.extend([0.0] * 13)  # 未使用 padding

            # ---- 19. Interaction Features (30) — 增强非线性表达 ----
            _nsec = float(len(sections_data))
            _addr_ratio = ep_val / max(si_val, 1.0)
            _code_ratio = sc_val / max(si_val, 1.0)
            _log_size = float(np.log1p(sz))
            _fpd = total_funcs / max(dll_count, 1.0)
            _exe_cnt = float(sum(1 for s in sections_data if "EXECUTE" in " ".join(s["props"])))
            _writ_cnt = float(sum(1 for s in sections_data if "WRITE" in " ".join(s["props"])))
            _rwx = 1.0 if _exe_cnt > 0 and _writ_cnt > 0 else 0.0
            _sec_ent_mean = float(np.mean(entropies)) if len(entropies) > 0 else 0.0
            _sec_ent_std = float(np.std(entropies)) if len(entropies) > 0 else 0.0
            _sec_ent_max = float(np.max(entropies)) if len(entropies) > 0 else 0.0
            _sec_size_max = float(np.max(sizes)) if len(sizes) > 0 else 0.0
            _has_sig = 1.0 if hasattr(pe, "DIRECTORY_ENTRY_SECURITY") else 0.0
            _has_dbg = 1.0 if hasattr(pe, "DIRECTORY_ENTRY_DEBUG") else 0.0
            _has_tls_f = 1.0 if hasattr(pe, "DIRECTORY_ENTRY_TLS") else 0.0
            _has_rsrc = 1.0 if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE") else 0.0
            _num_sym = float(getattr(pe.FILE_HEADER, "NumberOfSymbols", 0))
            _uncommon = float(sum(1 for s in sections_data if s["name"].lower() not in COMMON_LOWER))
            _overlay_cnt = float(sum(1 for s in sections_data if s["size"] > s["vsize"] * 1.5))
            _high_ent_cnt = float(sum(1 for e in entropies if e > 7.0))
            _empty_cnt = float(sum(1 for s in sections_data if not s["name"].strip()))
            _weighted_ent = float(np.sum(entropies * (sizes / float(sizes.sum())))) if len(entropies) > 0 and sizes.sum() > 0 else 0.0
            _exp_cnt = float(len(exp_names))
            _lolbin = float(lolbin_found)
            _is64_f = 1.0 if is_64 else 0.0
            F.append(_addr_ratio * _sec_ent_std)
            F.append(_code_ratio * _sec_ent_mean)
            F.append(_addr_ratio * total_funcs)
            F.append(_code_ratio * _has_sig)
            F.append(rsrc_ent * text_ent)
            F.append(_nsec * dll_count)
            F.append(_nsec * total_funcs)
            F.append(_exe_cnt * dll_count)
            F.append(_writ_cnt * _has_sig)
            F.append(_rwx * _log_size)
            F.append(_nsec * _uncommon)
            F.append(_sec_ent_max * _has_dbg)
            F.append(_sec_ent_std * _has_tls_f)
            F.append(_weighted_ent * _addr_ratio)
            F.append(_overlay_cnt * _has_sig)
            F.append(_high_ent_cnt * _empty_cnt)
            F.append(dll_count * _lolbin)
            F.append(float(np.log1p(total_funcs)) * _num_sym)
            F.append(_has_sig * _has_tls_f * _has_dbg)
            F.append(_has_rsrc * text_ent)
            F.append(float(np.var(hist)) * _sec_ent_max)
            F.append(_is64_f * _addr_ratio)
            F.append(_sec_size_max / max(sz, 1.0))
            F.append(_log_size * _nsec)
            F.append(_fpd * dll_count)
            F.append(_has_sig * _has_tls_f)
            F.append(_high_ent_cnt / max(_nsec, 1.0))
            F.append(_uncommon / max(_nsec, 1.0))
            F.append(_exp_cnt * _has_sig)
            F.append(float(len(exp_lower & SUSPICIOUS_EXPORTS)))

            arr = np.array(F, dtype=np.float32)
            arr = np.nan_to_num(arr, nan=0.0, posinf=1e6, neginf=-1e6)
            return arr

        except Exception:
            return None


def test_extract(exe_path: str) -> Optional[np.ndarray]:
    """快速测试: 从 EXE 提取特征。"""
    extractor = PEFeatureExtractor()
    feat = extractor.extract(exe_path)
    if feat is not None:
        print(f"  ✓ {os.path.basename(exe_path)}: {feat.shape[0]} dims")
    else:
        print(f"  ✗ {os.path.basename(exe_path)}: 提取失败")
    return feat


if __name__ == "__main__":
    import sys
    import argparse

    parser = argparse.ArgumentParser(
        description="Extract PE features to numpy array"
    )
    parser.add_argument("file", help="Path to PE file (exe/dll)")
    parser.add_argument(
        "-o", "--output",
        help="Output file path for features (.npy recommended)"
    )
    args = parser.parse_args()

    extractor = PEFeatureExtractor()
    feat = extractor.extract(args.file)
    if feat is None:
        print(f"Failed to extract features from {args.file}")
        sys.exit(1)
    print(f"Extracted {feat.shape[0]} features from {args.file}")
    if args.output:
        np.save(args.output, feat)
        print(f"Saved features to {args.output}")
    else:
        print("No output file specified, features not saved.")