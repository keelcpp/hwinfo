#include "hwinfo_internal.hpp"

#if !defined(_WIN32)

#include "keel/fs.h"

#if defined(__linux__)
#include <errno.h> // keel-lint: ignore
#include <sys/klog.h>
#elif defined(__APPLE__)
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#endif

namespace keel::hwinfo {

#if defined(__EMSCRIPTEN__)

Result<Array<PciDeviceInfo>> pci_devices(Allocator* alloc) { return Array<PciDeviceInfo>(alloc); }
Result<Array<UsbDeviceInfo>> usb_devices(Allocator* alloc) { return Array<UsbDeviceInfo>(alloc); }
Result<Array<GpuAdapterInfo>> gpu_adapters(Allocator* alloc) { return Array<GpuAdapterInfo>(alloc); }
Result<Array<KernelModuleInfo>> kernel_modules(Allocator* alloc) { return Array<KernelModuleInfo>(alloc); }
Result<String> kernel_log(Allocator* /*alloc*/) { return Error{ErrorCode::NotSupported, 0}; }

#elif defined(__linux__)

namespace {

[[nodiscard]] bool parse_pci_bdf(StringRef name, PciDeviceInfo& out) noexcept {
    // Expected sysfs BDF format: DDDD:BB:DD.F
    const usize c1 = name.find(':');
    if (c1 == kInvalidIndex) return false;
    const usize c2 = name.find(':', c1 + 1u);
    if (c2 == kInvalidIndex) return false;
    const usize dot = name.find('.', c2 + 1u);
    if (dot == kInvalidIndex) return false;

    u16 dom = 0;
    u16 bus = 0;
    u16 dev = 0;
    u16 fn = 0;
    if (!detail::parse_hex_u16(name.substr(0u, c1), dom)) return false;
    if (!detail::parse_hex_u16(name.substr(c1 + 1u, c2 - c1 - 1u), bus) || bus > 0xFFu) return false;
    if (!detail::parse_hex_u16(name.substr(c2 + 1u, dot - c2 - 1u), dev) || dev > 0x1Fu) return false;
    if (!detail::parse_hex_u16(name.substr(dot + 1u), fn) || fn > 0x07u) return false;
    out.domain = dom;
    out.bus = as<u8>(bus);
    out.device = as<u8>(dev);
    out.function = as<u8>(fn);
    return true;
}

} // namespace

Result<Array<PciDeviceInfo>> pci_devices(Allocator* alloc) {
    Allocator* a = alloc ? alloc : default_allocator();
    Array<PciDeviceInfo> out(a);
    ArenaTemp scratch = get_scratch(a);

    if (!fs_is_dir("/sys/bus/pci/devices")) {
        return out;
    }

    keel::discard(fs_read_dir("/sys/bus/pci/devices", [&](const DirEntry& ent) -> bool {
        PciDeviceInfo info{};
        if (!parse_pci_bdf(ent.name, info)) {
            return true;
        }
        const PathBuf vend_p = path_join_buf(ent.full_path, "vendor");
        const PathBuf dev_p = path_join_buf(ent.full_path, "device");
        const PathBuf cls_p = path_join_buf(ent.full_path, "class");

        if (auto v = fs_read_text(vend_p.as_ref(), scratch.allocator()); v.is_ok()) {
            keel::discard(detail::parse_hex_u16(v->as_ref(), info.vendor_id));
        }
        if (auto d = fs_read_text(dev_p.as_ref(), scratch.allocator()); d.is_ok()) {
            keel::discard(detail::parse_hex_u16(d->as_ref(), info.device_id));
        }
        if (auto c = fs_read_text(cls_p.as_ref(), scratch.allocator()); c.is_ok()) {
            u32 cc = 0;
            if (detail::parse_hex_u32(c->as_ref(), cc)) {
                info.class_code = as<u8>((cc >> 16u) & 0xFFu);
                info.subclass = as<u8>((cc >> 8u) & 0xFFu);
                info.prog_if = as<u8>(cc & 0xFFu);
            }
        }
        const PathBuf drv_link = path_join_buf(ent.full_path, "driver");
        if (auto lnk = fs_read_symlink(drv_link.as_ref(), scratch.allocator()); lnk.is_ok()) {
            info.driver = String::from(path_basename(lnk->as_ref()), a);
        }
        const PathBuf lbl_p = path_join_buf(ent.full_path, "label");
        if (auto lbl = fs_read_text(lbl_p.as_ref(), scratch.allocator()); lbl.is_ok()) {
            const StringRef t = detail::trim_ascii_ws(lbl->as_ref());
            if (!t.empty()) {
                info.name = String::from(t, a);
            }
        }
        if (info.name.empty()) {
            info.name = String::from(pci_class_name(info.class_code, info.subclass, info.prog_if), a);
        }
        out.push_back(keel::move(info));
        return true;
    }));
    return out;
}

Result<Array<UsbDeviceInfo>> usb_devices(Allocator* alloc) {
    Allocator* a = alloc ? alloc : default_allocator();
    Array<UsbDeviceInfo> out(a);
    ArenaTemp scratch = get_scratch(a);

    if (!fs_is_dir("/sys/bus/usb/devices")) {
        return out;
    }

    keel::discard(fs_read_dir("/sys/bus/usb/devices", [&](const DirEntry& ent) -> bool {
        if (ent.name.contains(':')) {
            return true; // Skip interface sub-nodes like 1-2:1.0
        }
        const PathBuf vid_p = path_join_buf(ent.full_path, "idVendor");
        const PathBuf pid_p = path_join_buf(ent.full_path, "idProduct");
        auto vid_txt = fs_read_text(vid_p.as_ref(), scratch.allocator());
        auto pid_txt = fs_read_text(pid_p.as_ref(), scratch.allocator());
        if (vid_txt.is_err() || pid_txt.is_err()) {
            return true;
        }
        UsbDeviceInfo info{};
        keel::discard(detail::parse_hex_u16(vid_txt->as_ref(), info.vendor_id));
        keel::discard(detail::parse_hex_u16(pid_txt->as_ref(), info.product_id));

        if (auto bn = fs_read_text(path_join_buf(ent.full_path, "busnum").as_ref(), scratch.allocator()); bn.is_ok()) {
            if (auto v = parse_u64(detail::trim_ascii_ws(bn->as_ref())); v.is_ok()) info.bus = as<u16>(*v);
        }
        if (auto dn = fs_read_text(path_join_buf(ent.full_path, "devnum").as_ref(), scratch.allocator()); dn.is_ok()) {
            if (auto v = parse_u64(detail::trim_ascii_ws(dn->as_ref())); v.is_ok()) info.address = as<u16>(*v);
        }
        if (auto cl = fs_read_text(path_join_buf(ent.full_path, "bDeviceClass").as_ref(), scratch.allocator()); cl.is_ok()) {
            u16 c16 = 0;
            if (detail::parse_hex_u16(cl->as_ref(), c16)) info.device_class = as<u8>(c16 & 0xFFu);
        }
        if (auto sp = fs_read_text(path_join_buf(ent.full_path, "speed").as_ref(), scratch.allocator()); sp.is_ok()) {
            const StringRef st = detail::trim_ascii_ws(sp->as_ref());
            const usize dot = st.find('.');
            if (auto v = parse_u64(dot == kInvalidIndex ? st : st.substr(0u, dot)); v.is_ok()) {
                info.speed_mbps = as<u32>(*v);
            }
        }
        if (auto mf = fs_read_text(path_join_buf(ent.full_path, "manufacturer").as_ref(), scratch.allocator()); mf.is_ok()) {
            info.manufacturer = String::from(detail::trim_ascii_ws(mf->as_ref()), a);
        }
        if (auto pr = fs_read_text(path_join_buf(ent.full_path, "product").as_ref(), scratch.allocator()); pr.is_ok()) {
            info.product = String::from(detail::trim_ascii_ws(pr->as_ref()), a);
        }
        out.push_back(keel::move(info));
        return true;
    }));
    return out;
}

Result<Array<GpuAdapterInfo>> gpu_adapters(Allocator* alloc) {
    Allocator* a = alloc ? alloc : default_allocator();
    Array<GpuAdapterInfo> out(a);
    ArenaTemp scratch = get_scratch(a);

    auto pci = pci_devices(scratch.allocator());
    if (pci.is_err()) {
        return pci.error();
    }
    for (usize i = 0u; i < pci->size(); ++i) {
        const auto& dev = (*pci)[i];
        if (dev.class_code != 0x03u) {
            continue;
        }
        GpuAdapterInfo gpu{};
        gpu.name = String::from(dev.name.as_ref(), a);
        gpu.driver = String::from(dev.driver.as_ref(), a);
        gpu.vendor_id = dev.vendor_id;
        gpu.device_id = dev.device_id;

        const String vram_p = format_alloc(
            scratch.allocator(),
            "/sys/bus/pci/devices/{:04x}:{:02x}:{:02x}.{:x}/mem_info_vram_total",
            dev.domain, dev.bus, dev.device, dev.function);
        if (auto vr = fs_read_text(vram_p.as_ref(), scratch.allocator()); vr.is_ok()) {
            if (auto b = parse_u64(detail::trim_ascii_ws(vr->as_ref())); b.is_ok()) {
                gpu.vram_bytes = *b;
            }
        }
        out.push_back(keel::move(gpu));
    }
    return out;
}

Result<Array<KernelModuleInfo>> kernel_modules(Allocator* alloc) {
    Allocator* a = alloc ? alloc : default_allocator();
    Array<KernelModuleInfo> out(a);
    ArenaTemp scratch = get_scratch(a);

    auto txt = fs_read_text("/proc/modules", scratch.allocator());
    if (txt.is_err()) {
        return txt.error();
    }
    const StringRef sv = txt->as_ref();
    usize pos = 0u;
    while (pos < sv.size()) {
        usize nl = sv.find('\n', pos);
        if (nl == kInvalidIndex) nl = sv.size();
        const StringRef line = sv.substr(pos, nl - pos);
        pos = (nl < sv.size()) ? (nl + 1u) : sv.size();
        if (line.empty()) continue;

        // Format: name size ref_count deps state base_addr
        usize p = 0u;
        auto next_tok = [&]() -> StringRef {
            while (p < line.size() && (line[p] == ' ' || line[p] == '\t')) ++p;
            const usize s = p;
            while (p < line.size() && line[p] != ' ' && line[p] != '\t') ++p;
            return line.substr(s, p - s);
        };
        const StringRef name_t = next_tok();
        const StringRef size_tok = next_tok();
        const StringRef ref_t = next_tok();
        const StringRef deps_t = next_tok();
        const StringRef state_t = next_tok();
        const StringRef addr_t = next_tok();
        keel::unused(deps_t, state_t);
        if (name_t.empty()) continue;

        KernelModuleInfo mod{};
        mod.name = String::from(name_t, a);
        if (auto sz = parse_u64(size_tok); sz.is_ok()) mod.size_bytes = *sz;
        if (auto rc = parse_u64(ref_t); rc.is_ok()) mod.ref_count = as<u32>(*rc);
        if (!addr_t.empty()) keel::discard(detail::parse_hex_u64(addr_t, mod.base_address));
        out.push_back(keel::move(mod));
    }
    return out;
}

Result<String> kernel_log(Allocator* alloc) {
    Allocator* a = alloc ? alloc : default_allocator();
    const i32 sz = ::klogctl(10 /* SYSLOG_ACTION_SIZE_BUFFER */, nullptr, 0);
    const i32 cap = (sz > 0) ? sz : (256 * 1024);
    String buf(a);
    buf.resize(as<usize>(cap));
    const i32 n = ::klogctl(3 /* SYSLOG_ACTION_READ_ALL */, buf.data(), cap);
    if (n < 0) {
        const i32 e = errno;
        if (e == EPERM || e == EACCES) {
            return Error{ErrorCode::PermissionDenied, e};
        }
        return Error{ErrorCode::IoError, e};
    }
    buf.resize(as<usize>(n));
    return buf;
}

#elif defined(__APPLE__)

namespace {

[[nodiscard]] bool ioreg_data_u32(io_registry_entry_t entry, CFStringRef key, u32& out) noexcept {
    CFTypeRef prop = IORegistryEntryCreateCFProperty(entry, key, kCFAllocatorDefault, 0);
    if (!prop) return false;
    bool ok = false;
    if (CFGetTypeID(prop) == CFDataGetTypeID()) {
        auto data = static_cast<CFDataRef>(prop);
        const CFIndex len = CFDataGetLength(data);
        const UInt8* bytes = CFDataGetBytePtr(data);
        if (bytes && len >= 2) {
            u32 val = 0u;
            const usize n = (len >= 4) ? 4u : as<usize>(len);
            for (usize i = 0u; i < n; ++i) {
                val |= (as<u32>(bytes[i]) << (i * 8u));
            }
            out = val;
            ok = true;
        }
    } else if (CFGetTypeID(prop) == CFNumberGetTypeID()) {
        i64 v64 = 0;
        if (CFNumberGetValue(static_cast<CFNumberRef>(prop), kCFNumberSInt64Type, &v64)) {
            out = as<u32>(v64);
            ok = true;
        }
    }
    CFRelease(prop);
    return ok;
}

[[nodiscard]] String ioreg_string(io_registry_entry_t entry, CFStringRef key, Allocator* alloc) {
    Allocator* a = alloc ? alloc : default_allocator();
    CFTypeRef prop = IORegistryEntryCreateCFProperty(entry, key, kCFAllocatorDefault, 0);
    if (!prop) return String(a);
    String out(a);
    if (CFGetTypeID(prop) == CFStringGetTypeID()) {
        char buf[256]{};
        if (CFStringGetCString(static_cast<CFStringRef>(prop), buf, sizeof(buf), kCFStringEncodingUTF8)) {
            out = String::from(StringRef(buf), a);
        }
    } else if (CFGetTypeID(prop) == CFDataGetTypeID()) {
        auto data = static_cast<CFDataRef>(prop);
        const CFIndex len = CFDataGetLength(data);
        const UInt8* bytes = CFDataGetBytePtr(data);
        if (bytes && len > 0) {
            usize slen = as<usize>(len);
            while (slen > 0u && bytes[slen - 1u] == 0u) --slen;
            out = String::from(StringRef(reinterpret_cast<const char*>(bytes), slen), a);
        }
    }
    CFRelease(prop);
    return out;
}

} // namespace

Result<Array<PciDeviceInfo>> pci_devices(Allocator* alloc) {
    Allocator* a = alloc ? alloc : default_allocator();
    Array<PciDeviceInfo> out(a);
    io_iterator_t iter = 0;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("IOPCIDevice"), &iter) != KERN_SUCCESS) {
        return out;
    }
    io_registry_entry_t service = 0;
    while ((service = IOIteratorNext(iter)) != 0) {
        PciDeviceInfo info{};
        u32 v = 0;
        if (ioreg_data_u32(service, CFSTR("vendor-id"), v)) info.vendor_id = as<u16>(v & 0xFFFFu);
        if (ioreg_data_u32(service, CFSTR("device-id"), v)) info.device_id = as<u16>(v & 0xFFFFu);
        if (ioreg_data_u32(service, CFSTR("class-code"), v)) {
            info.class_code = as<u8>((v >> 16u) & 0xFFu);
            info.subclass = as<u8>((v >> 8u) & 0xFFu);
            info.prog_if = as<u8>(v & 0xFFu);
        }
        info.name = ioreg_string(service, CFSTR("model"), a);
        if (info.name.empty()) {
            io_name_t nbuf{};
            if (IORegistryEntryGetName(service, nbuf) == KERN_SUCCESS) {
                info.name = String::from(StringRef(nbuf), a);
            }
        }
        IOObjectRelease(service);
        out.push_back(keel::move(info));
    }
    IOObjectRelease(iter);
    return out;
}

Result<Array<UsbDeviceInfo>> usb_devices(Allocator* alloc) {
    Allocator* a = alloc ? alloc : default_allocator();
    Array<UsbDeviceInfo> out(a);
    io_iterator_t iter = 0;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("IOUSBHostDevice"), &iter) != KERN_SUCCESS) {
        return out;
    }
    io_registry_entry_t service = 0;
    while ((service = IOIteratorNext(iter)) != 0) {
        UsbDeviceInfo info{};
        u32 v = 0;
        if (ioreg_data_u32(service, CFSTR("idVendor"), v)) info.vendor_id = as<u16>(v & 0xFFFFu);
        if (ioreg_data_u32(service, CFSTR("idProduct"), v)) info.product_id = as<u16>(v & 0xFFFFu);
        if (ioreg_data_u32(service, CFSTR("bDeviceClass"), v)) info.device_class = as<u8>(v & 0xFFu);
        if (ioreg_data_u32(service, CFSTR("USB Address"), v)) info.address = as<u16>(v & 0xFFFFu);
        info.manufacturer = ioreg_string(service, CFSTR("USB Vendor Name"), a);
        info.product = ioreg_string(service, CFSTR("USB Product Name"), a);
        if (info.product.empty()) {
            io_name_t nbuf{};
            if (IORegistryEntryGetName(service, nbuf) == KERN_SUCCESS) {
                info.product = String::from(StringRef(nbuf), a);
            }
        }
        IOObjectRelease(service);
        out.push_back(keel::move(info));
    }
    IOObjectRelease(iter);
    return out;
}

Result<Array<GpuAdapterInfo>> gpu_adapters(Allocator* alloc) {
    Allocator* a = alloc ? alloc : default_allocator();
    Array<GpuAdapterInfo> out(a);
    io_iterator_t iter = 0;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("IOAccelerator"), &iter) == KERN_SUCCESS) {
        io_registry_entry_t service = 0;
        while ((service = IOIteratorNext(iter)) != 0) {
            GpuAdapterInfo gpu{};
            gpu.name = ioreg_string(service, CFSTR("model"), a);
            if (gpu.name.empty()) {
                io_name_t nbuf{};
                if (IORegistryEntryGetName(service, nbuf) == KERN_SUCCESS) {
                    gpu.name = String::from(StringRef(nbuf), a);
                }
            }
            gpu.driver = ioreg_string(service, CFSTR("IOClass"), a);
            IOObjectRelease(service);
            out.push_back(keel::move(gpu));
        }
        IOObjectRelease(iter);
    }
    return out;
}

Result<Array<KernelModuleInfo>> kernel_modules(Allocator* alloc) {
    return Array<KernelModuleInfo>(alloc);
}

Result<String> kernel_log(Allocator* /*alloc*/) {
    return Error{ErrorCode::NotSupported, 0};
}

#else

Result<Array<PciDeviceInfo>> pci_devices(Allocator* alloc) { return Array<PciDeviceInfo>(alloc); }
Result<Array<UsbDeviceInfo>> usb_devices(Allocator* alloc) { return Array<UsbDeviceInfo>(alloc); }
Result<Array<GpuAdapterInfo>> gpu_adapters(Allocator* alloc) { return Array<GpuAdapterInfo>(alloc); }
Result<Array<KernelModuleInfo>> kernel_modules(Allocator* alloc) { return Array<KernelModuleInfo>(alloc); }
Result<String> kernel_log(Allocator* /*alloc*/) { return Error{ErrorCode::NotSupported, 0}; }

#endif

} // namespace keel::hwinfo

#endif // !_WIN32
