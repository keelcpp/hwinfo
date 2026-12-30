#include "hwinfo_internal.hpp"

#if defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef PSAPI_VERSION
#define PSAPI_VERSION 2
#endif
#include <windows.h>
#include <psapi.h>
#include <setupapi.h>

namespace keel::hwinfo {

namespace {

// {4d36e968-e325-11ce-bfc1-08002be10318}
constexpr GUID kGuidDevClassDisplay = {
    0x4d36e968u, 0xe325u, 0x11ceu, {0xbfu, 0xc1u, 0x08u, 0x00u, 0x2bu, 0xe1u, 0x03u, 0x18u}
};

[[nodiscard]] String wide_to_utf8(const wchar_t* w, usize wlen, Allocator* alloc) {
    Allocator* a = alloc ? alloc : default_allocator();
    if (!w || wlen == 0u) {
        return String(a);
    }
    const i32 u8len = WideCharToMultiByte(CP_UTF8, 0, w, as<i32>(wlen), nullptr, 0, nullptr, nullptr);
    if (u8len <= 0) {
        return String(a);
    }
    String out(a);
    out.resize(as<usize>(u8len));
    WideCharToMultiByte(CP_UTF8, 0, w, as<i32>(wlen), out.data(), u8len, nullptr, nullptr);
    return out;
}

[[nodiscard]] String wide_z_to_utf8(const wchar_t* w, Allocator* alloc) {
    if (!w) return String(alloc);
    usize n = 0u;
    while (w[n] != L'\0') ++n;
    return wide_to_utf8(w, n, alloc);
}

[[nodiscard]] String read_dev_reg_string(HDEVINFO devs, SP_DEVINFO_DATA& dev, DWORD prop, Allocator* alloc) {
    Allocator* a = alloc ? alloc : default_allocator();
    DWORD reg_type = 0;
    DWORD needed_bytes = 0;
    SetupDiGetDeviceRegistryPropertyW(devs, &dev, prop, &reg_type, nullptr, 0, &needed_bytes);
    if (needed_bytes < sizeof(wchar_t)) {
        return String(a);
    }
    ArenaTemp scratch = get_scratch(a);
    SmallArray<u8, 512> buf(scratch.allocator());
    buf.resize(as<usize>(needed_bytes) + sizeof(wchar_t), u8{0});
    if (!SetupDiGetDeviceRegistryPropertyW(devs, &dev, prop, &reg_type, buf.data(), needed_bytes, nullptr)) {
        return String(a);
    }
    // For REG_MULTI_SZ, convert embedded NULs between entries into '\n' so we can inspect all hardware IDs.
    const auto* wptr = reinterpret_cast<const wchar_t*>(buf.data());
    const usize total_w = as<usize>(needed_bytes) / sizeof(wchar_t);
    if (reg_type == REG_MULTI_SZ) {
        SmallArray<wchar_t, 256> joined(scratch.allocator());
        usize i = 0u;
        while (i < total_w && wptr[i] != L'\0') {
            if (!joined.empty()) joined.push_back(L'\n');
            while (i < total_w && wptr[i] != L'\0') {
                joined.push_back(wptr[i]);
                ++i;
            }
            ++i;
        }
        return wide_to_utf8(joined.data(), joined.size(), a);
    }
    return wide_z_to_utf8(wptr, a);
}

[[nodiscard]] bool read_dev_reg_dword(HDEVINFO devs, SP_DEVINFO_DATA& dev, DWORD prop, u32& out_val) noexcept {
    DWORD reg_type = 0;
    DWORD val = 0;
    if (SetupDiGetDeviceRegistryPropertyW(devs, &dev, prop, &reg_type,
                                          reinterpret_cast<PBYTE>(&val), sizeof(val), nullptr)) {
        out_val = as<u32>(val);
        return true;
    }
    return false;
}

[[nodiscard]] usize find_ci(StringRef hay, StringRef needle) noexcept {
    if (needle.empty() || needle.size() > hay.size()) return kInvalidIndex;
    const usize lim = hay.size() - needle.size();
    for (usize i = 0u; i <= lim; ++i) {
        if (hay.substr(i, needle.size()).equals_ignore_ascii_case(needle)) {
            return i;
        }
    }
    return kInvalidIndex;
}

void parse_pci_hwid(StringRef hwids, PciDeviceInfo& out) noexcept {
    if (const usize vp = find_ci(hwids, "VEN_"); vp != kInvalidIndex && vp + 8u <= hwids.size()) {
        u16 v = 0;
        if (detail::parse_hex_u16(hwids.substr(vp + 4u, 4u), v)) out.vendor_id = v;
    }
    if (const usize dp = find_ci(hwids, "DEV_"); dp != kInvalidIndex && dp + 8u <= hwids.size()) {
        u16 d = 0;
        if (detail::parse_hex_u16(hwids.substr(dp + 4u, 4u), d)) out.device_id = d;
    }
    if (const usize cp = find_ci(hwids, "CC_"); cp != kInvalidIndex && cp + 7u <= hwids.size()) {
        usize hex_len = 0u;
        while (cp + 3u + hex_len < hwids.size() && hex_len < 6u) {
            const char c = hwids[cp + 3u + hex_len];
            const bool is_hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!is_hex) break;
            ++hex_len;
        }
        if (hex_len >= 6u) {
            u32 cc = 0;
            if (detail::parse_hex_u32(hwids.substr(cp + 3u, 6u), cc)) {
                out.class_code = as<u8>((cc >> 16u) & 0xFFu);
                out.subclass = as<u8>((cc >> 8u) & 0xFFu);
                out.prog_if = as<u8>(cc & 0xFFu);
            }
        } else if (hex_len >= 4u) {
            u16 cc = 0;
            if (detail::parse_hex_u16(hwids.substr(cp + 3u, 4u), cc)) {
                out.class_code = as<u8>((cc >> 8u) & 0xFFu);
                out.subclass = as<u8>(cc & 0xFFu);
            }
        }
    }
}

} // namespace

Result<Array<PciDeviceInfo>> pci_devices(Allocator* alloc) {
    Allocator* a = alloc ? alloc : default_allocator();
    Array<PciDeviceInfo> out(a);
    ArenaTemp scratch = get_scratch(a);

    HDEVINFO devs = SetupDiGetClassDevsW(nullptr, L"PCI", nullptr, DIGCF_PRESENT | DIGCF_ALLCLASSES);
    if (devs == INVALID_HANDLE_VALUE) {
        return Error{ErrorCode::IoError, as<i32>(GetLastError())};
    }

    SP_DEVINFO_DATA dev{};
    dev.cbSize = sizeof(dev);
    for (DWORD idx = 0; SetupDiEnumDeviceInfo(devs, idx, &dev); ++idx) {
        PciDeviceInfo info{};
        const String hwids = read_dev_reg_string(devs, dev, SPDRP_HARDWAREID, scratch.allocator());
        parse_pci_hwid(hwids.as_ref(), info);

        u32 bus_num = 0;
        if (read_dev_reg_dword(devs, dev, SPDRP_BUSNUMBER, bus_num)) {
            info.bus = as<u8>(bus_num & 0xFFu);
        }
        u32 addr = 0;
        if (read_dev_reg_dword(devs, dev, SPDRP_ADDRESS, addr)) {
            info.device = as<u8>((addr >> 16u) & 0x1Fu);
            info.function = as<u8>(addr & 0x07u);
        }

        info.name = read_dev_reg_string(devs, dev, SPDRP_FRIENDLYNAME, a);
        if (info.name.empty()) {
            info.name = read_dev_reg_string(devs, dev, SPDRP_DEVICEDESC, a);
        }
        if (info.name.empty()) {
            info.name = String::from(pci_class_name(info.class_code, info.subclass, info.prog_if), a);
        }
        info.driver = read_dev_reg_string(devs, dev, SPDRP_SERVICE, a);
        out.push_back(keel::move(info));
    }
    SetupDiDestroyDeviceInfoList(devs);
    return out;
}

Result<Array<UsbDeviceInfo>> usb_devices(Allocator* alloc) {
    Allocator* a = alloc ? alloc : default_allocator();
    Array<UsbDeviceInfo> out(a);
    ArenaTemp scratch = get_scratch(a);

    HDEVINFO devs = SetupDiGetClassDevsW(nullptr, L"USB", nullptr, DIGCF_PRESENT | DIGCF_ALLCLASSES);
    if (devs == INVALID_HANDLE_VALUE) {
        return Error{ErrorCode::IoError, as<i32>(GetLastError())};
    }

    SP_DEVINFO_DATA dev{};
    dev.cbSize = sizeof(dev);
    u16 synthetic_addr = 1u;
    for (DWORD idx = 0; SetupDiEnumDeviceInfo(devs, idx, &dev); ++idx) {
        const String hwids = read_dev_reg_string(devs, dev, SPDRP_HARDWAREID, scratch.allocator());
        // Skip child composite interfaces (&MI_00, &MI_01) so each physical USB device is listed once.
        if (find_ci(hwids.as_ref(), "&MI_") != kInvalidIndex) {
            continue;
        }
        UsbDeviceInfo info{};
        if (const usize vp = find_ci(hwids.as_ref(), "VID_"); vp != kInvalidIndex && vp + 8u <= hwids.size()) {
            keel::discard(detail::parse_hex_u16(hwids.as_ref().substr(vp + 4u, 4u), info.vendor_id));
        }
        if (const usize pp = find_ci(hwids.as_ref(), "PID_"); pp != kInvalidIndex && pp + 8u <= hwids.size()) {
            keel::discard(detail::parse_hex_u16(hwids.as_ref().substr(pp + 4u, 4u), info.product_id));
        }
        if (info.vendor_id == 0u && info.product_id == 0u &&
            find_ci(hwids.as_ref(), "ROOT_HUB") == kInvalidIndex) {
            continue;
        }

        u32 bus_num = 0;
        if (read_dev_reg_dword(devs, dev, SPDRP_BUSNUMBER, bus_num)) {
            info.bus = as<u16>(bus_num & 0xFFFFu);
        }
        u32 port_addr = 0;
        if (read_dev_reg_dword(devs, dev, SPDRP_ADDRESS, port_addr)) {
            info.port = as<u16>(port_addr & 0xFFFFu);
        }
        info.address = synthetic_addr++;
        info.manufacturer = read_dev_reg_string(devs, dev, SPDRP_MFG, a);
        info.product = read_dev_reg_string(devs, dev, SPDRP_FRIENDLYNAME, a);
        if (info.product.empty()) {
            info.product = read_dev_reg_string(devs, dev, SPDRP_DEVICEDESC, a);
        }
        out.push_back(keel::move(info));
    }
    SetupDiDestroyDeviceInfoList(devs);
    return out;
}

Result<Array<GpuAdapterInfo>> gpu_adapters(Allocator* alloc) {
    Allocator* a = alloc ? alloc : default_allocator();
    Array<GpuAdapterInfo> out(a);
    ArenaTemp scratch = get_scratch(a);

    HDEVINFO devs = SetupDiGetClassDevsW(&kGuidDevClassDisplay, nullptr, nullptr, DIGCF_PRESENT);
    if (devs == INVALID_HANDLE_VALUE) {
        return Error{ErrorCode::IoError, as<i32>(GetLastError())};
    }

    SP_DEVINFO_DATA dev{};
    dev.cbSize = sizeof(dev);
    for (DWORD idx = 0; SetupDiEnumDeviceInfo(devs, idx, &dev); ++idx) {
        GpuAdapterInfo gpu{};
        const String hwids = read_dev_reg_string(devs, dev, SPDRP_HARDWAREID, scratch.allocator());
        if (const usize vp = find_ci(hwids.as_ref(), "VEN_"); vp != kInvalidIndex && vp + 8u <= hwids.size()) {
            keel::discard(detail::parse_hex_u16(hwids.as_ref().substr(vp + 4u, 4u), gpu.vendor_id));
        }
        if (const usize dp = find_ci(hwids.as_ref(), "DEV_"); dp != kInvalidIndex && dp + 8u <= hwids.size()) {
            keel::discard(detail::parse_hex_u16(hwids.as_ref().substr(dp + 4u, 4u), gpu.device_id));
        }
        gpu.name = read_dev_reg_string(devs, dev, SPDRP_FRIENDLYNAME, a);
        if (gpu.name.empty()) {
            gpu.name = read_dev_reg_string(devs, dev, SPDRP_DEVICEDESC, a);
        }
        gpu.driver = read_dev_reg_string(devs, dev, SPDRP_SERVICE, a);

        HKEY hkey = SetupDiOpenDevRegKey(devs, &dev, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_READ);
        if (hkey != INVALID_HANDLE_VALUE) {
            u64 qw_mem = 0ULL;
            DWORD cb = sizeof(qw_mem);
            DWORD rtype = 0;
            if (RegQueryValueExW(hkey, L"HardwareInformation.qwMemorySize", nullptr, &rtype,
                                 reinterpret_cast<LPBYTE>(&qw_mem), &cb) == ERROR_SUCCESS &&
                cb == sizeof(qw_mem)) {
                gpu.vram_bytes = qw_mem;
            } else {
                DWORD dw_mem = 0;
                cb = sizeof(dw_mem);
                if (RegQueryValueExW(hkey, L"HardwareInformation.MemorySize", nullptr, &rtype,
                                     reinterpret_cast<LPBYTE>(&dw_mem), &cb) == ERROR_SUCCESS &&
                    cb == sizeof(dw_mem)) {
                    gpu.vram_bytes = as<u64>(dw_mem);
                }
            }
            wchar_t drv_ver[128]{};
            cb = sizeof(drv_ver) - sizeof(wchar_t);
            if (RegQueryValueExW(hkey, L"DriverVersion", nullptr, &rtype,
                                 reinterpret_cast<LPBYTE>(drv_ver), &cb) == ERROR_SUCCESS &&
                drv_ver[0] != L'\0') {
                const String ver = wide_z_to_utf8(drv_ver, scratch.allocator());
                if (!ver.empty()) {
                    gpu.driver = gpu.driver.empty()
                        ? String::from(ver.as_ref(), a)
                        : format_alloc(a, "{} ({})", gpu.driver.as_ref(), ver.as_ref());
                }
            }
            RegCloseKey(hkey);
        }
        out.push_back(keel::move(gpu));
    }
    SetupDiDestroyDeviceInfoList(devs);
    return out;
}

Result<Array<KernelModuleInfo>> kernel_modules(Allocator* alloc) {
    Allocator* a = alloc ? alloc : default_allocator();
    Array<KernelModuleInfo> out(a);
    ArenaTemp scratch = get_scratch(a);

    // 1. Try K32EnumDeviceDrivers (requires non-null lpImageBase pointer; may be restricted under Win11 24H2+ KASLR).
    Array<LPVOID> bases(512u, nullptr, scratch.allocator());
    DWORD needed = 0;
    if (EnumDeviceDrivers(bases.data(), as<DWORD>(bases.size() * sizeof(LPVOID)), &needed) && needed > 0) {
        if (as<usize>(needed) > bases.size() * sizeof(LPVOID)) {
            bases.resize(as<usize>(needed) / sizeof(LPVOID) + 32u, nullptr);
            if (!EnumDeviceDrivers(bases.data(), as<DWORD>(bases.size() * sizeof(LPVOID)), &needed)) {
                needed = 0;
            }
        }
        const usize count = as<usize>(needed) / sizeof(LPVOID);
        wchar_t wname[MAX_PATH + 1]{};
        wchar_t wpath[MAX_PATH + 1]{};
        for (usize i = 0u; i < count; ++i) {
            if (!bases[i]) continue;
            KernelModuleInfo mod{};
            mod.base_address = as<u64>(reinterpret_cast<usize>(bases[i]));
            const DWORD nlen = GetDeviceDriverBaseNameW(bases[i], wname, MAX_PATH);
            if (nlen > 0) {
                mod.name = wide_to_utf8(wname, as<usize>(nlen), a);
            }
            const DWORD plen = GetDeviceDriverFileNameW(bases[i], wpath, MAX_PATH);
            if (plen > 0) {
                mod.path = wide_to_utf8(wpath, as<usize>(plen), a);
            }
            if (!mod.name.empty() || !mod.path.empty()) {
                out.push_back(keel::move(mod));
            }
        }
    }

    if (!out.empty()) {
        return out;
    }

    // 2. Unprivileged fallback: enumerate active kernel drivers via Service Control Manager (works under HVCI/KASLR).
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) {
        return out;
    }
    DWORD bytes_needed = 0;
    DWORD services_returned = 0;
    DWORD resume_handle = 0;
    EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_ACTIVE,
                          nullptr, 0, &bytes_needed, &services_returned, &resume_handle, nullptr);
    if (bytes_needed > 0) {
        Array<u8> sbuf(as<usize>(bytes_needed) + 1024u, u8{0}, scratch.allocator());
        resume_handle = 0;
        if (EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_ACTIVE,
                                  sbuf.data(), as<DWORD>(sbuf.size()), &bytes_needed,
                                  &services_returned, &resume_handle, nullptr)) {
            const auto* entries = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(sbuf.data());
            for (DWORD i = 0; i < services_returned; ++i) {
                KernelModuleInfo mod{};
                mod.name = wide_z_to_utf8(entries[i].lpServiceName, a);
                mod.path = wide_z_to_utf8(entries[i].lpDisplayName, a);
                mod.ref_count = 1u;
                if (!mod.name.empty()) {
                    out.push_back(keel::move(mod));
                }
            }
        }
    }
    CloseServiceHandle(scm);
    return out;
}

Result<String> kernel_log(Allocator* /*alloc*/) {
    return Error{ErrorCode::NotSupported, 0};
}

} // namespace keel::hwinfo

#endif // _WIN32
