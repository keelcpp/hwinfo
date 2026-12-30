#include "keel/hwinfo.h"
#include "keel/format.h"

namespace {

using namespace keel::hwinfo;

keel::i32 g_passed = 0;
keel::i32 g_failed = 0;

void check_impl(bool cond, const char* expr, const char* file, keel::i32 line) {
    if (cond) {
        ++g_passed;
    } else {
        keel::eprintln("[FAIL] {}:{}: {}", file, line, expr);
        ++g_failed;
    }
}

#define CHECK(expr) check_impl((expr), #expr, __FILE__, __LINE__)

} // namespace

int main() {
    // 1. PCI class descriptions
    CHECK(pci_class_name(0x01u, 0x08u, 0x02u) == "NVMe Controller");
    CHECK(pci_class_name(0x03u, 0x00u) == "VGA Compatible Controller");
    CHECK(pci_class_name(0x0Cu, 0x03u, 0x30u) == "USB xHCI Controller");
    CHECK(!pci_class_name(0xFFu).empty());

    // 2. PCI / USB / GPU / Kernel modules queries
    auto pci = pci_devices();
    CHECK(pci.is_ok());
    if (pci.is_ok()) {
        for (keel::usize i = 0u; i < pci->size(); ++i) {
            CHECK(!(*pci)[i].name.empty());
        }
    }

    auto usb = usb_devices();
    CHECK(usb.is_ok());

    auto gpu = gpu_adapters();
    CHECK(gpu.is_ok());
    if (gpu.is_ok()) {
        for (keel::usize i = 0u; i < gpu->size(); ++i) {
            CHECK(!(*gpu)[i].name.empty());
        }
    }

    auto mods = kernel_modules();
    CHECK(mods.is_ok());
#if defined(_WIN32) || defined(__linux__)
    if (mods.is_ok()) {
        CHECK(!mods->empty());
    }
#endif

    auto klog = kernel_log();
    CHECK(klog.is_ok() ||
          klog.error().code == keel::ErrorCode::NotSupported ||
          klog.error().code == keel::ErrorCode::PermissionDenied);

    // 3. Network interfaces, active sockets, loopback DNS & loopback ICMP ping
#if !defined(__EMSCRIPTEN__)
    auto nics = net_interfaces();
    CHECK(nics.is_ok() && !nics->empty());
    if (nics.is_ok()) {
        bool has_loop = false;
        for (keel::usize i = 0u; i < nics->size(); ++i) {
            CHECK(!(*nics)[i].name.empty());
            if ((*nics)[i].loopback || (*nics)[i].ipv4.as_ref() == "127.0.0.1") {
                has_loop = true;
            }
        }
        CHECK(has_loop);
    }

    auto socks = net_sockets();
    CHECK(socks.is_ok());
#if defined(_WIN32) || defined(__linux__)
    if (socks.is_ok()) {
        CHECK(!socks->empty());
    }
#endif

    CHECK(net_resolve_dns(keel::StringRef{}).error().code == keel::ErrorCode::InvalidArgument);
    auto dns_loop = net_resolve_dns("127.0.0.1");
    CHECK(dns_loop.is_ok() && !dns_loop->empty() && (*dns_loop)[0].as_ref() == "127.0.0.1");

    CHECK(net_ping(keel::StringRef{}, 1u, 500u).error().code == keel::ErrorCode::InvalidArgument);
    CHECK(net_ping("127.0.0.1", 0u, 500u).error().code == keel::ErrorCode::InvalidArgument);
    auto ping_loop = net_ping("127.0.0.1", 2u, 1000u);
    if (ping_loop.is_ok()) {
        CHECK(ping_loop->transmitted == 2u);
        CHECK(ping_loop->received == 2u);
        CHECK(ping_loop->rtt_ms.size() == 2u);
        CHECK(ping_loop->min_ms >= 0.0 && ping_loop->max_ms >= ping_loop->min_ms);
        CHECK(ping_loop->resolved_ip.as_ref() == "127.0.0.1");
    } else {
        CHECK(ping_loop.error().code == keel::ErrorCode::PermissionDenied);
    }
#endif

    keel::println("hwinfo tests finished: {} passed, {} failed", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
