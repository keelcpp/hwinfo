#include "hwinfo_internal.hpp"

namespace keel::hwinfo {

StringRef pci_class_name(u8 class_code, u8 subclass, u8 prog_if) noexcept {
    switch (class_code) {
    case 0x01u:
        if (subclass == 0x08u && (prog_if == 0x02u || prog_if == 0xFFu)) return "NVMe Controller";
        if (subclass == 0x06u) return "SATA Controller";
        if (subclass == 0x07u) return "SAS Controller";
        if (subclass == 0x04u) return "RAID Controller";
        return "Mass Storage Controller";
    case 0x02u:
        if (subclass == 0x00u) return "Ethernet Controller";
        if (subclass == 0x80u) return "Network / Wi-Fi Controller";
        return "Network Controller";
    case 0x03u:
        if (subclass == 0x00u) return "VGA Compatible Controller";
        if (subclass == 0x02u) return "3D GPU Controller";
        return "Display Controller";
    case 0x04u:
        if (subclass == 0x03u) return "HD Audio Controller";
        return "Multimedia Controller";
    case 0x05u:
        return "Memory Controller";
    case 0x06u:
        if (subclass == 0x00u) return "Host Bridge";
        if (subclass == 0x01u) return "ISA Bridge";
        if (subclass == 0x04u) return "PCI-to-PCI Bridge";
        return "Bridge Device";
    case 0x07u:
        return "Communication Controller";
    case 0x08u:
        return "System Peripheral";
    case 0x09u:
        return "Input Device Controller";
    case 0x0Cu:
        if (subclass == 0x03u) {
            if (prog_if == 0x30u) return "USB xHCI Controller";
            if (prog_if == 0x20u) return "USB EHCI Controller";
            return "USB Controller";
        }
        if (subclass == 0x05u) return "SMBus Controller";
        return "Serial Bus Controller";
    case 0x0Du:
        return "Wireless Controller";
    case 0x10u:
        return "Encryption Controller";
    case 0x11u:
        return "Signal Processing Controller";
    default:
        return "PCI Device";
    }
}

namespace detail {

StringRef trim_ascii_ws(StringRef s) noexcept {
    usize b = 0u;
    usize e = s.size();
    while (b < e && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n' || s[b] == '\0')) {
        ++b;
    }
    while (e > b && (s[e - 1u] == ' ' || s[e - 1u] == '\t' || s[e - 1u] == '\r' || s[e - 1u] == '\n' || s[e - 1u] == '\0')) {
        --e;
    }
    return s.substr(b, e - b);
}

bool parse_hex_u64(StringRef s, u64& out) noexcept {
    s = trim_ascii_ws(s);
    if (s.size() >= 2u && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s = s.substr(2u);
    }
    if (s.empty() || s.size() > 16u) {
        return false;
    }
    u64 acc = 0ULL;
    for (usize i = 0u; i < s.size(); ++i) {
        const char c = s[i];
        u64 nib = 0ULL;
        if (c >= '0' && c <= '9') {
            nib = as<u64>(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            nib = as<u64>(c - 'a' + 10);
        } else if (c >= 'A' && c <= 'F') {
            nib = as<u64>(c - 'A' + 10);
        } else {
            return false;
        }
        acc = (acc << 4u) | nib;
    }
    out = acc;
    return true;
}

bool parse_hex_u32(StringRef s, u32& out) noexcept {
    u64 v = 0ULL;
    if (!parse_hex_u64(s, v) || v > 0xFFFFFFFFULL) {
        return false;
    }
    out = as<u32>(v);
    return true;
}

bool parse_hex_u16(StringRef s, u16& out) noexcept {
    u64 v = 0ULL;
    if (!parse_hex_u64(s, v) || v > 0xFFFFULL) {
        return false;
    }
    out = as<u16>(v);
    return true;
}

String format_mac_bytes(const u8* bytes, usize len, Allocator* alloc) {
    Allocator* a = alloc ? alloc : default_allocator();
    if (!bytes || len == 0u) {
        return String(a);
    }
    static constexpr char kHex[] = "0123456789abcdef";
    String out(a);
    out.reserve(len * 3u - 1u);
    for (usize i = 0u; i < len; ++i) {
        if (i > 0u) {
            out.push_back(':');
        }
        out.push_back(kHex[(bytes[i] >> 4u) & 0x0Fu]);
        out.push_back(kHex[bytes[i] & 0x0Fu]);
    }
    return out;
}

String ipv4_prefix_to_netmask(u8 prefix_len, Allocator* alloc) {
    Allocator* a = alloc ? alloc : default_allocator();
    if (prefix_len > 32u) {
        prefix_len = 32u;
    }
    const u32 mask = (prefix_len == 0u) ? 0u : (0xFFFFFFFFu << (32u - as<u32>(prefix_len)));
    return format_alloc(a, "{}.{}.{}.{}",
                        (mask >> 24u) & 0xFFu,
                        (mask >> 16u) & 0xFFu,
                        (mask >> 8u) & 0xFFu,
                        mask & 0xFFu);
}

void finalize_ping_stats(PingReport& report) noexcept {
    if (report.rtt_ms.empty()) {
        report.min_ms = 0.0;
        report.avg_ms = 0.0;
        report.max_ms = 0.0;
        return;
    }
    f64 lo = report.rtt_ms[0];
    f64 hi = report.rtt_ms[0];
    f64 sum = 0.0;
    for (usize i = 0u; i < report.rtt_ms.size(); ++i) {
        const f64 v = report.rtt_ms[i];
        if (v < lo) lo = v;
        if (v > hi) hi = v;
        sum += v;
    }
    report.min_ms = lo;
    report.max_ms = hi;
    report.avg_ms = sum / as<f64>(report.rtt_ms.size());
}

} // namespace detail

} // namespace keel::hwinfo
