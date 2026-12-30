#pragma once

#include "keel/hwinfo.h"

#include "keel/arena.h"
#include "keel/format.h"
#include "keel/number.h"
#include "keel/small_array.h"

namespace keel::hwinfo::detail {

[[nodiscard]] StringRef trim_ascii_ws(StringRef s) noexcept;
[[nodiscard]] bool parse_hex_u16(StringRef s, u16& out) noexcept;
[[nodiscard]] bool parse_hex_u32(StringRef s, u32& out) noexcept;
[[nodiscard]] bool parse_hex_u64(StringRef s, u64& out) noexcept;
[[nodiscard]] String format_mac_bytes(const u8* bytes, usize len, Allocator* alloc);
[[nodiscard]] String ipv4_prefix_to_netmask(u8 prefix_len, Allocator* alloc);
void finalize_ping_stats(PingReport& report) noexcept;

} // namespace keel::hwinfo::detail
