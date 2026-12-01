#pragma once
#include "atv/codec.hpp"
namespace atv {
// Bounded binary-plist support for the RTI keyed archive only.
Bytes rti_session_uuid(const Bytes& archive);
Bytes rti_insert_text(const Bytes& uuid,const std::u16string& text);
}
