#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include <variant>
#include <utility>
#include <map>
#include <array>
namespace atv {
using Bytes = std::vector<uint8_t>;
struct Value {
    using Array = std::vector<Value>;
    using Map = std::vector<std::pair<std::string, Value>>;
    using UUID = std::array<uint8_t,16>;
    using Data = std::variant<std::monostate,bool,uint64_t,double,std::string,Bytes,Array,Map,UUID>;
    Data data;
    Value() = default;
    Value(bool v):data(v){}
    Value(int v);
    Value(uint64_t v):data(v){}
    Value(double v):data(v){}
    Value(const char* v):data(std::string(v)){}
    Value(std::string v):data(std::move(v)){}
    Value(Bytes v):data(std::move(v)){}
    Value(Array v):data(std::move(v)){}
    Value(Map v):data(std::move(v)){}
    Value(UUID v):data(v){}
    const Value* find(const std::string& key) const;
    bool operator==(const Value& other) const {return data==other.data;}
};
Bytes pack(const Value& value);
Value unpack(const Bytes& bytes);
using Tlv = std::map<uint8_t,Bytes>;
Bytes tlv_pack(const Tlv& fields);
Tlv tlv_unpack(const Bytes& bytes);
Bytes ascii(const std::string& text);
std::string hex(const Bytes& bytes);
Bytes unhex(const std::string& text);
enum class FrameType : uint8_t { NoOp=1, PairSetupStart=3, PairSetupNext=4, PairVerifyStart=5, PairVerifyNext=6, Unencrypted=7, Encrypted=8, Plain=9 };
Bytes frame_header(FrameType type, size_t length);
size_t frame_length(const Bytes& header);
Value request_message(const std::string& id, uint64_t xid, Value::Map content);
}
