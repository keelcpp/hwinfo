# keel::hwinfo

Zero-STL C++20 cross-platform hardware bus, kernel module/log, and local network diagnostics library built exclusively on [`keel`](https://github.com/keelcpp/keel), `-fno-exceptions -fno-rtti` compatible (Windows / Linux / macOS / WASM / freestanding-friendly).

## SAST Tools

[![PVS-Studio](https://img.shields.io/badge/PVS--Studio-SAST%20Verified-01a8e5?style=for-the-badge)](https://pvs-studio.com/pvs-studio/?utm_source=website&utm_medium=github&utm_campaign=open_source)

[PVS-Studio](https://pvs-studio.com/pvs-studio/?utm_source=website&utm_medium=github&utm_campaign=open_source) - static code analyzer for Enterprise (C, C++, C#, Go, and Java) and Web (JS and TS) development.

## Features

- **Zero STL / Lightweight Link Graph**: Single public header `<keel/hwinfo.h>` returning `keel::Result<...>` with zero TLS/X.509/bignum dependencies.
- **Hardware Buses & Display Adapters**:
  - `pci_devices()` and `pci_class_name(class_code, subclass, prog_if)` — PCI/PCIe BDF, Vendor/Device IDs, class codes, device names, and bound drivers (`SetupDi` on Win32, `/sys/bus/pci/devices` on Linux, `ioreg` on macOS).
  - `usb_devices()` — USB bus/port/address, VID:PID, negotiated speed (Mbps), manufacturer, and product strings.
  - `gpu_adapters()` — Display/GPU adapter enumeration with Vendor/Device IDs, driver strings, and dedicated VRAM bytes (`DXGI` on Win32, `/sys/class/drm` on Linux, `system_profiler` / `ioreg` on macOS).
- **Kernel Modules & Ring Buffer**:
  - `kernel_modules()` — Loaded kernel drivers/modules with base address, size, reference count, and binary path (`EnumDeviceDrivers` + SCM driver fallback on Win32, `/proc/modules` on Linux, `kextstat` on macOS).
  - `kernel_log()` — Kernel diagnostic log reader (`/dev/kmsg` / `dmesg` on Linux, `log show` on macOS, System Event Log on Win32).
- **Local Network & Unprivileged ICMP Diagnostics**:
  - `net_interfaces()` — Active NICs, IPv4/netmask/IPv6/gateway, MAC address, MTU, link/loopback flags, and RX/TX byte counters (`GetAdaptersAddresses` + `GetIfTable2` on Win32, `getifaddrs` + `/sys/class/net` on Linux/macOS).
  - `net_sockets()` — Active TCP and UDP socket endpoints with local/remote address:port, state, and owning PID (`GetExtendedTcpTable` / `GetExtendedUdpTable` on Win32, `/proc/net/{tcp,tcp6,udp,udp6}` on Linux).
  - `net_resolve_dns(host)` — IPv4/IPv6 DNS resolution via OS resolver (`getaddrinfo`).
  - `net_ping(host, count, timeout_ms)` — Unprivileged ICMP echo probes with per-packet RTT vector and min/avg/max statistics (`IcmpSendEcho2Ex` on Win32, `SOCK_DGRAM` `IPPROTO_ICMP` on Linux/macOS).

## Quick Example

```cpp
#include <keel/hwinfo.h>

if (auto devs = keel::hwinfo::pci_devices(); devs.is_ok()) {
    for (const auto& d : *devs) {
        const keel::StringRef cls = keel::hwinfo::pci_class_name(d.class_code, d.subclass, d.prog_if);
        keel::unused(cls);
    }
}

if (auto rep = keel::hwinfo::net_ping("127.0.0.1", 2u, 1000u); rep.is_ok()) {
    keel::unused(rep->avg_ms);
}
```

## Build & Test

Target: `keel_hwinfo` (alias `keel::hwinfo`), tests: `test_hwinfo`, `test_guidelines_headers`, and `test_header_purity`.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DKEEL_HWINFO_BUILD_TESTS=ON
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

## License

Zero-Clause BSD ([0BSD](LICENSE)).
