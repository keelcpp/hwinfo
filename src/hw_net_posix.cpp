#include "hwinfo_internal.hpp"

#if !defined(_WIN32)

#include "keel/fs.h"
#include "keel/time.h"

#if !defined(__EMSCRIPTEN__)
#include <arpa/inet.h>
#include <errno.h> // keel-lint: ignore
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#if defined(__linux__)
#include <netpacket/packet.h>
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__OpenBSD__)
#include <net/if_dl.h>
#endif
#endif

namespace keel::hwinfo {

#if defined(__EMSCRIPTEN__)

Result<Array<NetInterfaceInfo>> net_interfaces(Allocator* alloc) { return Array<NetInterfaceInfo>(alloc); }
Result<Array<NetSocketInfo>> net_sockets(Allocator* alloc) { return Array<NetSocketInfo>(alloc); }
Result<Array<String>> net_resolve_dns(StringRef /*host*/, Allocator* /*alloc*/) {
    return Error{ErrorCode::NotSupported, 0};
}
Result<PingReport> net_ping(StringRef /*host*/, u32 /*count*/, u32 /*timeout_ms*/, Allocator* /*alloc*/) {
    return Error{ErrorCode::NotSupported, 0};
}

#else

namespace {

[[nodiscard]] String sockaddr_to_str(const struct sockaddr* sa, Allocator* alloc) {
    Allocator* a = alloc ? alloc : default_allocator();
    if (!sa) return String(a);
    char buf[INET6_ADDRSTRLEN]{};
    if (sa->sa_family == AF_INET) {
        const auto* sin = reinterpret_cast<const struct sockaddr_in*>(sa);
        if (::inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) {
            return String::from(StringRef(buf), a);
        }
    } else if (sa->sa_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const struct sockaddr_in6*>(sa);
        if (::inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf))) {
            return String::from(StringRef(buf), a);
        }
    }
    return String(a);
}

[[nodiscard]] NetInterfaceInfo& find_or_add_nic(Array<NetInterfaceInfo>& list, StringRef name, Allocator* a) {
    for (usize i = 0u; i < list.size(); ++i) {
        if (list[i].name.as_ref() == name) {
            return list[i];
        }
    }
    NetInterfaceInfo nic{};
    nic.name = String::from(name, a);
    list.push_back(keel::move(nic));
    return list.back();
}

#if defined(__linux__)
[[nodiscard]] String parse_linux_hex_ipv4(StringRef hex8, Allocator* a) {
    u32 raw = 0u;
    if (!detail::parse_hex_u32(hex8, raw)) {
        return String::from("0.0.0.0", a);
    }
    return format_alloc(a, "{}.{}.{}.{}",
                        raw & 0xFFu,
                        (raw >> 8u) & 0xFFu,
                        (raw >> 16u) & 0xFFu,
                        (raw >> 24u) & 0xFFu);
}

[[nodiscard]] StringRef linux_tcp_state_name(u32 st) noexcept {
    switch (st) {
    case 0x01u: return "ESTABLISHED";
    case 0x02u: return "SYN_SENT";
    case 0x03u: return "SYN_RECV";
    case 0x04u: return "FIN_WAIT1";
    case 0x05u: return "FIN_WAIT2";
    case 0x06u: return "TIME_WAIT";
    case 0x07u: return "CLOSE";
    case 0x08u: return "CLOSE_WAIT";
    case 0x09u: return "LAST_ACK";
    case 0x0Au: return "LISTEN";
    case 0x0Bu: return "CLOSING";
    default: return "UNKNOWN";
    }
}

void parse_proc_net_table(StringRef path, StringRef proto, Array<NetSocketInfo>& out, Allocator* a) {
    ArenaTemp scratch = get_scratch(a);
    auto txt = fs_read_text(path, scratch.allocator());
    if (txt.is_err()) return;
    const StringRef sv = txt->as_ref();
    usize pos = 0u;
    bool first_line = true;
    while (pos < sv.size()) {
        usize nl = sv.find('\n', pos);
        if (nl == kInvalidIndex) nl = sv.size();
        const StringRef line = sv.substr(pos, nl - pos);
        pos = (nl < sv.size()) ? (nl + 1u) : sv.size();
        if (first_line) {
            first_line = false;
            continue;
        }
        usize p = 0u;
        auto next_tok = [&]() -> StringRef {
            while (p < line.size() && (line[p] == ' ' || line[p] == '\t')) ++p;
            const usize s = p;
            while (p < line.size() && line[p] != ' ' && line[p] != '\t') ++p;
            return line.substr(s, p - s);
        };
        const StringRef sl_tok = next_tok();
        const StringRef loc_tok = next_tok();
        const StringRef rem_tok = next_tok();
        const StringRef st_tok = next_tok();
        keel::unused(sl_tok);
        if (loc_tok.empty() || rem_tok.empty() || st_tok.empty()) continue;

        const usize lc = loc_tok.find(':');
        const usize rc = rem_tok.find(':');
        if (lc == kInvalidIndex || rc == kInvalidIndex) continue;

        NetSocketInfo info{};
        info.protocol = String::from(proto, a);
        info.local_addr = parse_linux_hex_ipv4(loc_tok.substr(0u, lc), a);
        keel::discard(detail::parse_hex_u16(loc_tok.substr(lc + 1u), info.local_port));
        info.remote_addr = parse_linux_hex_ipv4(rem_tok.substr(0u, rc), a);
        keel::discard(detail::parse_hex_u16(rem_tok.substr(rc + 1u), info.remote_port));
        u32 st_num = 0u;
        keel::discard(detail::parse_hex_u32(st_tok, st_num));
        info.state = String::from(proto == "udp" ? StringRef("UNCONN") : linux_tcp_state_name(st_num), a);
        out.push_back(keel::move(info));
    }
}
#endif

[[nodiscard]] u16 icmp_checksum(const u8* data, usize len) noexcept {
    u32 sum = 0u;
    usize i = 0u;
    while (i + 1u < len) {
        const u32 word = (as<u32>(data[i]) << 8u) | as<u32>(data[i + 1u]);
        sum += word;
        i += 2u;
    }
    if (i < len) {
        sum += (as<u32>(data[i]) << 8u);
    }
    while ((sum >> 16u) != 0u) {
        sum = (sum & 0xFFFFu) + (sum >> 16u);
    }
    return as<u16>(~sum & 0xFFFFu);
}

} // namespace

Result<Array<NetInterfaceInfo>> net_interfaces(Allocator* alloc) {
    Allocator* a = alloc ? alloc : default_allocator();
    Array<NetInterfaceInfo> out(a);
    ArenaTemp scratch = get_scratch(a);

    struct ifaddrs* ifap = nullptr;
    if (::getifaddrs(&ifap) != 0 || !ifap) {
        return Error{ErrorCode::IoError, errno};
    }

    for (const struct ifaddrs* ifa = ifap; ifa != nullptr; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name) continue;
        NetInterfaceInfo& nic = find_or_add_nic(out, StringRef(ifa->ifa_name), a);
        nic.up = (ifa->ifa_flags & IFF_UP) != 0u;
        nic.loopback = (ifa->ifa_flags & IFF_LOOPBACK) != 0u;
        if (!ifa->ifa_addr) continue;

        if (ifa->ifa_addr->sa_family == AF_INET && nic.ipv4.empty()) {
            nic.ipv4 = sockaddr_to_str(ifa->ifa_addr, a);
            if (ifa->ifa_netmask) {
                nic.netmask = sockaddr_to_str(ifa->ifa_netmask, a);
            }
        } else if (ifa->ifa_addr->sa_family == AF_INET6 && nic.ipv6.empty()) {
            nic.ipv6 = sockaddr_to_str(ifa->ifa_addr, a);
        }
#if defined(__linux__)
        else if (ifa->ifa_addr->sa_family == AF_PACKET && nic.mac.empty()) {
            const auto* sll = reinterpret_cast<const struct sockaddr_ll*>(ifa->ifa_addr);
            if (sll->sll_halen > 0u) {
                nic.mac = detail::format_mac_bytes(sll->sll_addr, as<usize>(sll->sll_halen), a);
            }
        }
#elif defined(AF_LINK)
        else if (ifa->ifa_addr->sa_family == AF_LINK && nic.mac.empty()) {
            const auto* sdl = reinterpret_cast<const struct sockaddr_dl*>(ifa->ifa_addr);
            if (sdl->sdl_alen > 0u) {
                const auto* mac_ptr = reinterpret_cast<const u8*>(LLADDR(sdl));
                nic.mac = detail::format_mac_bytes(mac_ptr, as<usize>(sdl->sdl_alen), a);
            }
        }
#endif
    }
    ::freeifaddrs(ifap);

#if defined(__linux__)
    for (usize i = 0u; i < out.size(); ++i) {
        const String mtu_p = format_alloc(scratch.allocator(), "/sys/class/net/{}/mtu", out[i].name.as_ref());
        if (auto mt = fs_read_text(mtu_p.as_ref(), scratch.allocator()); mt.is_ok()) {
            if (auto v = parse_u64(detail::trim_ascii_ws(mt->as_ref())); v.is_ok()) out[i].mtu = as<u32>(*v);
        }
        const String rx_p = format_alloc(scratch.allocator(), "/sys/class/net/{}/statistics/rx_bytes", out[i].name.as_ref());
        if (auto rx = fs_read_text(rx_p.as_ref(), scratch.allocator()); rx.is_ok()) {
            if (auto v = parse_u64(detail::trim_ascii_ws(rx->as_ref())); v.is_ok()) out[i].rx_bytes = *v;
        }
        const String tx_p = format_alloc(scratch.allocator(), "/sys/class/net/{}/statistics/tx_bytes", out[i].name.as_ref());
        if (auto tx = fs_read_text(tx_p.as_ref(), scratch.allocator()); tx.is_ok()) {
            if (auto v = parse_u64(detail::trim_ascii_ws(tx->as_ref())); v.is_ok()) out[i].tx_bytes = *v;
        }
    }
    if (auto rt_txt = fs_read_text("/proc/net/route", scratch.allocator()); rt_txt.is_ok()) {
        const StringRef sv = rt_txt->as_ref();
        usize pos = 0u;
        bool hdr = true;
        while (pos < sv.size()) {
            usize nl = sv.find('\n', pos);
            if (nl == kInvalidIndex) nl = sv.size();
            const StringRef line = sv.substr(pos, nl - pos);
            pos = (nl < sv.size()) ? (nl + 1u) : sv.size();
            if (hdr) { hdr = false; continue; }
            usize p = 0u;
            auto next_tok = [&]() -> StringRef {
                while (p < line.size() && (line[p] == ' ' || line[p] == '\t')) ++p;
                const usize s = p;
                while (p < line.size() && line[p] != ' ' && line[p] != '\t') ++p;
                return line.substr(s, p - s);
            };
            const StringRef iface = next_tok();
            const StringRef dest = next_tok();
            const StringRef gw = next_tok();
            if (dest == "00000000" && !gw.empty() && gw != "00000000") {
                for (usize i = 0u; i < out.size(); ++i) {
                    if (out[i].name.as_ref() == iface && out[i].gateway.empty()) {
                        out[i].gateway = parse_linux_hex_ipv4(gw, a);
                    }
                }
            }
        }
    }
#endif
    return out;
}

Result<Array<NetSocketInfo>> net_sockets(Allocator* alloc) {
    Allocator* a = alloc ? alloc : default_allocator();
    Array<NetSocketInfo> out(a);
#if defined(__linux__)
    parse_proc_net_table("/proc/net/tcp", "tcp", out, a);
    parse_proc_net_table("/proc/net/udp", "udp", out, a);
#endif
    return out;
}

Result<Array<String>> net_resolve_dns(StringRef host, Allocator* alloc) {
    if (host.empty()) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    Allocator* a = alloc ? alloc : default_allocator();
    ArenaTemp scratch = get_scratch(a);
    const String chost = String::from(host, scratch.allocator());

    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    const i32 rc = ::getaddrinfo(chost.c_str(), nullptr, &hints, &res);
    if (rc != 0 || !res) {
        return Error{ErrorCode::NotFound, rc};
    }

    Array<String> out(a);
    for (const struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
        String ip = sockaddr_to_str(p->ai_addr, a);
        if (ip.empty()) continue;
        bool dup = false;
        for (usize k = 0u; k < out.size(); ++k) {
            if (out[k].as_ref() == ip.as_ref()) {
                dup = true;
                break;
            }
        }
        if (!dup) out.push_back(keel::move(ip));
    }
    ::freeaddrinfo(res);
    return out;
}

Result<PingReport> net_ping(StringRef host, u32 count, u32 timeout_ms, Allocator* alloc) {
    if (host.empty() || count == 0u) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    Allocator* a = alloc ? alloc : default_allocator();
    ArenaTemp scratch = get_scratch(a);
    const String chost = String::from(host, scratch.allocator());

    struct addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    const i32 rc = ::getaddrinfo(chost.c_str(), nullptr, &hints, &res);
    if (rc != 0 || !res || !res->ai_addr) {
        if (res) ::freeaddrinfo(res);
        return Error{ErrorCode::NotFound, rc};
    }
    struct sockaddr_in target = *reinterpret_cast<const struct sockaddr_in*>(res->ai_addr);
    String resolved_str = sockaddr_to_str(res->ai_addr, a);
    ::freeaddrinfo(res);

    PingReport report{};
    report.host = String::from(host, a);
    report.resolved_ip = keel::move(resolved_str);
    report.rtt_ms = Array<f64>(a);
    report.rtt_ms.reserve(as<usize>(count));

    const u32 eff_timeout = (timeout_ms == 0u) ? 1000u : timeout_ms;
    const i32 icmp_fd = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    if (icmp_fd >= 0) {
        for (u32 seq = 0u; seq < count; ++seq) {
            ++report.transmitted;
            u8 pkt[32]{};
            pkt[0] = 8u; // ICMP Echo Request
            pkt[1] = 0u;
            pkt[6] = as<u8>((seq >> 8u) & 0xFFu);
            pkt[7] = as<u8>(seq & 0xFFu);
            for (usize k = 8u; k < sizeof(pkt); ++k) pkt[k] = as<u8>(0x40u + k);
            const u16 csum = icmp_checksum(pkt, sizeof(pkt));
            pkt[2] = as<u8>((csum >> 8u) & 0xFFu);
            pkt[3] = as<u8>(csum & 0xFFu);

            const u64 t0 = monotonic_ns();
            const isize sent = ::sendto(
                icmp_fd, pkt, sizeof(pkt), 0,
                reinterpret_cast<const struct sockaddr*>(&target), sizeof(target));
            if (sent < 0) continue;

            struct pollfd pfd{};
            pfd.fd = icmp_fd;
            pfd.events = POLLIN;
            if (::poll(&pfd, 1u, as<i32>(eff_timeout)) > 0 && (pfd.revents & POLLIN) != 0) {
                u8 rbuf[256]{};
                struct sockaddr_in from{};
                socklen_t flen = sizeof(from);
                const isize rn = ::recvfrom(
                    icmp_fd, rbuf, sizeof(rbuf), 0,
                    reinterpret_cast<struct sockaddr*>(&from), &flen);
                const u64 dt_ns = monotonic_ns() - t0;
                if (rn >= 8) {
                    ++report.received;
                    report.rtt_ms.push_back(as<f64>(dt_ns) / 1000000.0);
                }
            }
        }
        ::close(icmp_fd);
        detail::finalize_ping_stats(report);
        return report;
    }

    return Error{ErrorCode::PermissionDenied, errno};
}

#endif

} // namespace keel::hwinfo

#endif // !_WIN32
