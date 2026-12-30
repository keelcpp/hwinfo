#include "hwinfo_internal.hpp"

#if defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <icmpapi.h>

#include "keel/sync.h"
#include "keel/time.h"

namespace keel::hwinfo {

namespace {

bool ensure_winsock() noexcept {
    static OnceFlag s_once;
    static bool s_ok = false;
    call_once(s_once, []() noexcept {
        WSADATA wsa{};
        s_ok = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    });
    return s_ok;
}

[[nodiscard]] String wide_z_to_u8(const wchar_t* w, Allocator* alloc) {
    Allocator* a = alloc ? alloc : default_allocator();
    if (!w) return String(a);
    usize len = 0u;
    while (w[len] != L'\0') ++len;
    if (len == 0u) return String(a);
    const i32 u8len = WideCharToMultiByte(CP_UTF8, 0, w, as<i32>(len), nullptr, 0, nullptr, nullptr);
    if (u8len <= 0) return String(a);
    String out(a);
    out.resize(as<usize>(u8len));
    WideCharToMultiByte(CP_UTF8, 0, w, as<i32>(len), out.data(), u8len, nullptr, nullptr);
    return out;
}

[[nodiscard]] bool u8_to_wide_z(StringRef s, SmallArray<wchar_t, 256>& out) {
    out.clear();
    if (s.empty()) {
        out.push_back(L'\0');
        return true;
    }
    const i32 wlen = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), as<i32>(s.size()), nullptr, 0);
    if (wlen <= 0) return false;
    out.resize(as<usize>(wlen) + 1u);
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), as<i32>(s.size()), out.data(), wlen);
    out[as<usize>(wlen)] = L'\0';
    return true;
}

[[nodiscard]] String sockaddr_to_ip(const SOCKADDR* sa, Allocator* alloc) {
    Allocator* a = alloc ? alloc : default_allocator();
    if (!sa) return String(a);
    char buf[INET6_ADDRSTRLEN]{};
    if (sa->sa_family == AF_INET) {
        const auto* sin = reinterpret_cast<const sockaddr_in*>(sa);
        if (InetNtopA(AF_INET, &sin->sin_addr, buf, sizeof(buf))) {
            return String::from(StringRef(buf), a);
        }
    } else if (sa->sa_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(sa);
        if (InetNtopA(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf))) {
            return String::from(StringRef(buf), a);
        }
    }
    return String(a);
}

[[nodiscard]] String ipv4_dword_to_str(DWORD net_order_ip, Allocator* alloc) {
    Allocator* a = alloc ? alloc : default_allocator();
    IN_ADDR addr{};
    addr.S_un.S_addr = net_order_ip;
    char buf[INET_ADDRSTRLEN]{};
    if (InetNtopA(AF_INET, &addr, buf, sizeof(buf))) {
        return String::from(StringRef(buf), a);
    }
    return String::from("0.0.0.0", a);
}

[[nodiscard]] StringRef tcp_state_name(DWORD st) noexcept {
    switch (st) {
    case MIB_TCP_STATE_CLOSED: return "CLOSED";
    case MIB_TCP_STATE_LISTEN: return "LISTEN";
    case MIB_TCP_STATE_SYN_SENT: return "SYN_SENT";
    case MIB_TCP_STATE_SYN_RCVD: return "SYN_RECV";
    case MIB_TCP_STATE_ESTAB: return "ESTABLISHED";
    case MIB_TCP_STATE_FIN_WAIT1: return "FIN_WAIT1";
    case MIB_TCP_STATE_FIN_WAIT2: return "FIN_WAIT2";
    case MIB_TCP_STATE_CLOSE_WAIT: return "CLOSE_WAIT";
    case MIB_TCP_STATE_CLOSING: return "CLOSING";
    case MIB_TCP_STATE_LAST_ACK: return "LAST_ACK";
    case MIB_TCP_STATE_TIME_WAIT: return "TIME_WAIT";
    case MIB_TCP_STATE_DELETE_TCB: return "DELETE_TCB";
    default: return "UNKNOWN";
    }
}

} // namespace

Result<Array<NetInterfaceInfo>> net_interfaces(Allocator* alloc) {
    if (!ensure_winsock()) {
        return Error{ErrorCode::IoError, 0};
    }
    Allocator* a = alloc ? alloc : default_allocator();
    Array<NetInterfaceInfo> out(a);
    ArenaTemp scratch = get_scratch(a);

    constexpr ULONG kFlags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS;
    ULONG buf_len = 32768u;
    Array<u8> raw(as<usize>(buf_len), u8{0}, scratch.allocator());
    ULONG rc = ERROR_BUFFER_OVERFLOW;
    for (u32 attempt = 0u; attempt < 3u; ++attempt) {
        rc = GetAdaptersAddresses(AF_UNSPEC, kFlags, nullptr,
                                  reinterpret_cast<PIP_ADAPTER_ADDRESSES>(raw.data()), &buf_len);
        if (rc != ERROR_BUFFER_OVERFLOW) break;
        raw.resize(as<usize>(buf_len) + 4096u, u8{0});
    }
    if (rc != NO_ERROR) {
        return Error{ErrorCode::IoError, as<i32>(rc)};
    }

    for (auto* cur = reinterpret_cast<const IP_ADAPTER_ADDRESSES*>(raw.data()); cur != nullptr; cur = cur->Next) {
        NetInterfaceInfo nic{};
        nic.name = wide_z_to_u8(cur->FriendlyName, a);
        if (nic.name.empty() && cur->AdapterName) {
            nic.name = String::from(StringRef(cur->AdapterName), a);
        }
        if (cur->PhysicalAddressLength > 0u) {
            nic.mac = detail::format_mac_bytes(cur->PhysicalAddress, as<usize>(cur->PhysicalAddressLength), a);
        }
        nic.mtu = (cur->Mtu == 0xFFFFFFFFu) ? 0u : as<u32>(cur->Mtu);
        nic.up = (cur->OperStatus == IfOperStatusUp);
        nic.loopback = (cur->IfType == IF_TYPE_SOFTWARE_LOOPBACK);

        for (auto* ua = cur->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
            if (!ua->Address.lpSockaddr) continue;
            if (ua->Address.lpSockaddr->sa_family == AF_INET && nic.ipv4.empty()) {
                nic.ipv4 = sockaddr_to_ip(ua->Address.lpSockaddr, a);
                nic.netmask = detail::ipv4_prefix_to_netmask(as<u8>(ua->OnLinkPrefixLength), a);
            } else if (ua->Address.lpSockaddr->sa_family == AF_INET6 && nic.ipv6.empty()) {
                nic.ipv6 = sockaddr_to_ip(ua->Address.lpSockaddr, a);
            }
        }
        for (auto* gw = cur->FirstGatewayAddress; gw != nullptr; gw = gw->Next) {
            if (!gw->Address.lpSockaddr) continue;
            if (gw->Address.lpSockaddr->sa_family == AF_INET) {
                nic.gateway = sockaddr_to_ip(gw->Address.lpSockaddr, a);
                break;
            }
        }

        MIB_IF_ROW2 row{};
        row.InterfaceLuid = cur->Luid;
        if (GetIfEntry2(&row) == NO_ERROR) {
            nic.rx_bytes = as<u64>(row.InOctets);
            nic.tx_bytes = as<u64>(row.OutOctets);
        }
        out.push_back(keel::move(nic));
    }
    return out;
}

Result<Array<NetSocketInfo>> net_sockets(Allocator* alloc) {
    if (!ensure_winsock()) {
        return Error{ErrorCode::IoError, 0};
    }
    Allocator* a = alloc ? alloc : default_allocator();
    Array<NetSocketInfo> out(a);
    ArenaTemp scratch = get_scratch(a);

    // IPv4 TCP table with owning PID
    {
        DWORD sz = 0;
        GetExtendedTcpTable(nullptr, &sz, TRUE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if (sz > 0) {
            Array<u8> buf(as<usize>(sz) + 1024u, u8{0}, scratch.allocator());
            DWORD actual = as<DWORD>(buf.size());
            if (GetExtendedTcpTable(buf.data(), &actual, TRUE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
                const auto* tbl = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buf.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    const auto& r = tbl->table[i];
                    NetSocketInfo s{};
                    s.protocol = String::from("tcp", a);
                    s.local_addr = ipv4_dword_to_str(r.dwLocalAddr, a);
                    s.local_port = ntohs(as<u16>(r.dwLocalPort & 0xFFFFu));
                    s.remote_addr = ipv4_dword_to_str(r.dwRemoteAddr, a);
                    s.remote_port = (r.dwState == MIB_TCP_STATE_LISTEN)
                        ? u16{0}
                        : ntohs(as<u16>(r.dwRemotePort & 0xFFFFu));
                    s.state = String::from(tcp_state_name(r.dwState), a);
                    s.pid = as<u64>(r.dwOwningPid);
                    out.push_back(keel::move(s));
                }
            }
        }
    }

    // IPv4 UDP table with owning PID
    {
        DWORD sz = 0;
        GetExtendedUdpTable(nullptr, &sz, TRUE, AF_INET, UDP_TABLE_OWNER_PID, 0);
        if (sz > 0) {
            Array<u8> buf(as<usize>(sz) + 1024u, u8{0}, scratch.allocator());
            DWORD actual = as<DWORD>(buf.size());
            if (GetExtendedUdpTable(buf.data(), &actual, TRUE, AF_INET, UDP_TABLE_OWNER_PID, 0) == NO_ERROR) {
                const auto* tbl = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID*>(buf.data());
                for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
                    const auto& r = tbl->table[i];
                    NetSocketInfo s{};
                    s.protocol = String::from("udp", a);
                    s.local_addr = ipv4_dword_to_str(r.dwLocalAddr, a);
                    s.local_port = ntohs(as<u16>(r.dwLocalPort & 0xFFFFu));
                    s.remote_addr = String::from("*", a);
                    s.remote_port = 0u;
                    s.state = String::from("UNCONN", a);
                    s.pid = as<u64>(r.dwOwningPid);
                    out.push_back(keel::move(s));
                }
            }
        }
    }
    return out;
}

Result<Array<String>> net_resolve_dns(StringRef host, Allocator* alloc) {
    if (host.empty()) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    if (!ensure_winsock()) {
        return Error{ErrorCode::IoError, 0};
    }
    Allocator* a = alloc ? alloc : default_allocator();
    ArenaTemp scratch = get_scratch(a);
    SmallArray<wchar_t, 256> whost(scratch.allocator());
    if (!u8_to_wide_z(host, whost)) {
        return Error{ErrorCode::InvalidArgument, 0};
    }

    ADDRINFOW hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    ADDRINFOW* res = nullptr;
    const i32 rc = GetAddrInfoW(whost.data(), nullptr, &hints, &res);
    if (rc != 0 || !res) {
        return Error{ErrorCode::NotFound, rc};
    }

    Array<String> out(a);
    for (const ADDRINFOW* p = res; p != nullptr; p = p->ai_next) {
        String ip = sockaddr_to_ip(p->ai_addr, a);
        if (ip.empty()) continue;
        bool dup = false;
        for (usize k = 0u; k < out.size(); ++k) {
            if (out[k].as_ref() == ip.as_ref()) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            out.push_back(keel::move(ip));
        }
    }
    FreeAddrInfoW(res);
    return out;
}

Result<PingReport> net_ping(StringRef host, u32 count, u32 timeout_ms, Allocator* alloc) {
    if (host.empty() || count == 0u) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    if (!ensure_winsock()) {
        return Error{ErrorCode::IoError, 0};
    }
    Allocator* a = alloc ? alloc : default_allocator();
    ArenaTemp scratch = get_scratch(a);
    SmallArray<wchar_t, 256> whost(scratch.allocator());
    if (!u8_to_wide_z(host, whost)) {
        return Error{ErrorCode::InvalidArgument, 0};
    }

    ADDRINFOW hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    ADDRINFOW* res = nullptr;
    const i32 rc = GetAddrInfoW(whost.data(), nullptr, &hints, &res);
    if (rc != 0 || !res || !res->ai_addr) {
        if (res) FreeAddrInfoW(res);
        return Error{ErrorCode::NotFound, rc};
    }
    const auto* sin = reinterpret_cast<const sockaddr_in*>(res->ai_addr);
    const IPAddr dest_ip = sin->sin_addr.S_un.S_addr;
    String resolved_str = sockaddr_to_ip(res->ai_addr, a);
    FreeAddrInfoW(res);

    HANDLE hicmp = IcmpCreateFile();
    if (hicmp == INVALID_HANDLE_VALUE) {
        return Error{ErrorCode::IoError, as<i32>(GetLastError())};
    }

    PingReport report{};
    report.host = String::from(host, a);
    report.resolved_ip = keel::move(resolved_str);
    report.rtt_ms = Array<f64>(a);
    report.rtt_ms.reserve(as<usize>(count));

    static constexpr char kPayload[32] = "keel-hwinfo-icmp-echo-probe-012";
    constexpr DWORD kReplyBufSize = sizeof(ICMP_ECHO_REPLY) + sizeof(kPayload) + 64u;
    u8 reply_buf[kReplyBufSize]{};
    const DWORD eff_timeout = (timeout_ms == 0u) ? 1000u : as<DWORD>(timeout_ms);

    for (u32 seq = 0u; seq < count; ++seq) {
        ++report.transmitted;
        const u64 t0_ns = monotonic_ns();
        const DWORD replies = IcmpSendEcho(
            hicmp, dest_ip, const_cast<char*>(kPayload), sizeof(kPayload),
            nullptr, reply_buf, kReplyBufSize, eff_timeout);
        const u64 elapsed_ns = monotonic_ns() - t0_ns;
        if (replies > 0u) {
            const auto* rep = reinterpret_cast<const ICMP_ECHO_REPLY*>(reply_buf);
            if (rep->Status == IP_SUCCESS) {
                ++report.received;
                // Sub-millisecond accuracy on loopback where Win32 RoundTripTime rounds down to 0 ms.
                const f64 ms = (rep->RoundTripTime > 0u)
                    ? as<f64>(rep->RoundTripTime)
                    : (as<f64>(elapsed_ns) / 1000000.0);
                report.rtt_ms.push_back(ms);
            }
        }
    }

    IcmpCloseHandle(hicmp);
    detail::finalize_ping_stats(report);
    return report;
}

} // namespace keel::hwinfo

#endif // _WIN32
