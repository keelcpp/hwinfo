# keel::hwinfo

Zero-STL C++20 cross-platform hardware, kernel module, and local network diagnostics library built on `keel::keel`.

## Capabilities

- **Buses & Devices:** `pci_devices()`, `pci_class_name()`, `usb_devices()`, `gpu_adapters()`
- **Kernel & Drivers:** `kernel_modules()`, `kernel_log()`
- **Network Diagnostics:** `net_interfaces()`, `net_sockets()`, `net_resolve_dns()`, `net_ping()`
