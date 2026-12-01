#pragma once
#include "atv/codec.hpp"

namespace atv {
// Bounded binary property lists for AirPlay session and data messages.
Bytes write_binary_plist(const Value&);
Value read_binary_plist(const Bytes&);
}
