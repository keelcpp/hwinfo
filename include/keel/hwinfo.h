#pragma once

#include "keel/array.h"
#include "keel/core.h"
#include "keel/error.h"
#include "keel/memory.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/string.h"

namespace keel::hwinfo {

struct PciDeviceInfo {
    u16 domain = 0;
    u8 bus = 0;
    u8 device = 0;
    u8 function = 0;
    u16 vendor_id = 0;
    u16 device_id = 0;
    u8 class_code = 0;
    u8 subclass = 0;
    u8 prog_if = 0;
    String name{};
    String driver{};
};

struct UsbDeviceInfo {
    u16 bus = 0;
    u16 port = 0;
    u16 address = 0;
    u16 vendor_id = 0;
    u16 product_id = 0;
    u8 device_class = 0;
    u32 speed_mbps = 0;
    String manufacturer{};
    String product{};
};

struct GpuAdapterInfo {
    String name{};
    String driver{};
    u16 vendor_id = 0;
    u16 device_id = 0;
    u64 vram_bytes = 0;
};

struct KernelModuleInfo {
    String name{};
    String path{};
    u64 base_address = 0;
    u64 size_bytes = 0;
    u32 ref_count = 0;
};

struct NetInterfaceInfo {
    String name{};
    String ipv4{};
    String netmask{};
    String ipv6{};
    String gateway{};
    String mac{};
    u32 mtu = 0;
    bool up = false;
    bool loopback = false;
    u64 rx_bytes = 0;
    u64 tx_bytes = 0;
};

struct NetSocketInfo {
    String protocol{};
    String local_addr{};
    u16 local_port = 0;
    String remote_addr{};
    u16 remote_port = 0;
    String state{};
    u64 pid = 0;
};

struct PingReport {
    String host{};
    String resolved_ip{};
    u32 transmitted = 0;
    u32 received = 0;
    Array<f64> rtt_ms{};
    f64 min_ms = 0.0;
    f64 avg_ms = 0.0;
    f64 max_ms = 0.0;
};

// Human-readable PCI base/subclass category name (e.g. "VGA Controller", "NVMe Controller").
[[nodiscard]] StringRef pci_class_name(u8 class_code, u8 subclass = 0xFFu, u8 prog_if = 0xFFu) noexcept;

// Enumerates PCI / PCIe devices visible on the system.
[[nodiscard]] Result<Array<PciDeviceInfo>> pci_devices(Allocator* alloc = nullptr);

// Enumerates connected USB devices visible on the system.
[[nodiscard]] Result<Array<UsbDeviceInfo>> usb_devices(Allocator* alloc = nullptr);

// Enumerates display / GPU adapters on the system.
[[nodiscard]] Result<Array<GpuAdapterInfo>> gpu_adapters(Allocator* alloc = nullptr);

// Enumerates loaded kernel drivers / modules on the system.
[[nodiscard]] Result<Array<KernelModuleInfo>> kernel_modules(Allocator* alloc = nullptr);

// Reads the kernel diagnostic ring buffer (`dmesg`) when permitted by OS security policy.
[[nodiscard]] Result<String> kernel_log(Allocator* alloc = nullptr);

// Enumerates network interfaces, IP addresses, MACs, MTU, and traffic counters.
[[nodiscard]] Result<Array<NetInterfaceInfo>> net_interfaces(Allocator* alloc = nullptr);

// Enumerates active TCP and UDP sockets visible to the current user.
[[nodiscard]] Result<Array<NetSocketInfo>> net_sockets(Allocator* alloc = nullptr);

// Resolves `host` via the OS DNS resolver to deduplicated IPv4 / IPv6 address strings.
[[nodiscard]] Result<Array<String>> net_resolve_dns(StringRef host, Allocator* alloc = nullptr);

// Sends `count` echo probes to `host` with per-probe `timeout_ms` and summarizes RTT statistics.
[[nodiscard]] Result<PingReport> net_ping(StringRef host,
                                          u32 count = 4u,
                                          u32 timeout_ms = 1000u,
                                          Allocator* alloc = nullptr);

} // namespace keel::hwinfo
