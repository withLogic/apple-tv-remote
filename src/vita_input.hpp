#pragma once
#include <algorithm>
#include <cstdint>
#include <cstdlib>

namespace atv {
enum class StickDirection { None, Up, Down, Left, Right };

inline StickDirection left_stick_direction(StickDirection previous,uint8_t lx,uint8_t ly){
    constexpr int engage=58,release=36,switch_margin=14;
    const int x=int(lx)-128,y=int(ly)-128;
    int held=0;
    switch(previous){
    case StickDirection::Up:held=-y;break;
    case StickDirection::Down:held=y;break;
    case StickDirection::Left:held=-x;break;
    case StickDirection::Right:held=x;break;
    case StickDirection::None:break;
    }
    const int strength=std::max(std::abs(x),std::abs(y));
    if(held>=release&&(strength<engage||strength-held<switch_margin))return previous;
    if(strength<engage)return StickDirection::None;
    if(std::abs(x)>std::abs(y))return x>0?StickDirection::Right:StickDirection::Left;
    return y>0?StickDirection::Down:StickDirection::Up;
}
}
