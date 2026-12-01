#pragma once
#include "atv/codec.hpp"
#include <string>
#include <vector>
namespace atv {
struct AppArtwork {
    std::string bundle, store_name, url, original_url;
    bool catalog_valid=false;
};
enum class ArtworkCatalog { Television, AllApps };
struct ArtworkImage {
    unsigned width=0,height=0;
    Bytes rgba;
};
constexpr int artwork_tile_width=220, artwork_tile_height=132, artwork_tile_radius=16;
inline bool artwork_needs_download(bool online,bool system,bool manual_override,bool cached,bool refresh){
    return online&&!system&&!manual_override&&(refresh||!cached);
}
// Current grid followed by the next grid, clamped to the available app list.
struct ArtworkWindow {size_t first=0,end=0;};
inline ArtworkWindow artwork_window(size_t count,size_t selected,size_t page_size){
    if(!count||!page_size)return {};
    if(selected>=count)selected=count-1;
    const size_t first=selected/page_size*page_size;
    size_t end=first;
    for(int page=0;page<2;++page)end+=page_size<count-end?page_size:count-end;
    return {first,end};
}
bool valid_bundle_id(const std::string&);
bool valid_store_country(const std::string&);
bool is_apple_system_bundle(const std::string&);
std::string app_artwork_lookup_url(const std::string& bundle,const std::string& country,ArtworkCatalog);
// Match the bundle and prefer tvOS art. Television lookups require tvOS evidence.
AppArtwork parse_app_artwork(const Bytes& json,const std::string& expected,ArtworkCatalog);
bool decode_artwork_jpeg(const Bytes&,ArtworkImage&);
bool decode_media_artwork(const Bytes&,ArtworkImage&);
uint8_t rounded_artwork_alpha(float x,float y,int width,int height,int radius);
void prepare_artwork_tile(ArtworkImage&,bool keep_full_image=false);
}
