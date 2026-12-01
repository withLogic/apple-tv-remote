#include "atv/artwork.hpp"
#include <stdexcept>
#include <iostream>
using namespace atv;
static void check(bool ok,const char* what){if(!ok)throw std::runtime_error(what);}
int main(){try{
    check(!artwork_needs_download(true,false,false,true,false),"valid cached art is reused indefinitely");
    check(artwork_needs_download(true,false,false,false,false),"cache miss downloads");
    check(artwork_needs_download(true,false,false,true,true),"manual refresh downloads");
    check(!artwork_needs_download(false,false,false,false,true),"offline disables downloads");
    check(!artwork_needs_download(true,true,false,false,true),"bundled system art avoids lookup");
    check(!artwork_needs_download(true,false,true,true,true),"manual override wins");
    auto w=artwork_window(25,0,6);
    check(w.first==0&&w.end==12,"first grid and next grid");
    w=artwork_window(25,6,6);
    check(w.first==6&&w.end==18,"slide lookahead forward");
    w=artwork_window(25,23,6);
    check(w.first==18&&w.end==25,"partial final grid");
    w=artwork_window(25,24,6);
    check(w.first==24&&w.end==25,"final grid only");
    w=artwork_window(8,999,6);
    check(w.first==6&&w.end==8,"clamp after filtering");
    check(artwork_window(0,0,6).end==0&&artwork_window(9,0,0).end==0,"empty launcher");
    const auto tv=ArtworkCatalog::Television,all=ArtworkCatalog::AllApps;
    auto valid=ascii(R"({"results":[{"bundleId":"com.example.other","artworkUrl512":"https://is1-ssl.mzstatic.com/image/thumb/Test.lsr/512x512bb.jpg"},{"bundleId":"com.netflix.Netflix","trackName":"Netflix","artworkUrl512":"https://is1-ssl.mzstatic.com/image/thumb/Purple211/v4/a4/e5/App_Icon-marketing.lsr/512x512bb.jpg","appletvScreenshotUrls":["x"]}]})");
    auto icon=parse_app_artwork(valid,"com.netflix.netflix",tv);
    check(icon.catalog_valid,"valid catalog");
    check(parse_app_artwork(ascii("{\"results\":[]}"),"com.netflix.netflix",all).catalog_valid,"definitive catalog miss");
    check(!parse_app_artwork(ascii("not json"),"com.netflix.netflix",all).catalog_valid,"malformed catalog must not become a negative cache entry");
    check(icon.store_name=="Netflix"&&icon.url=="https://is1-ssl.mzstatic.com/image/thumb/Purple211/v4/a4/e5/App_Icon-marketing.lsr/320x192bb.jpg","tvOS icon and sizing");
    check(icon.original_url=="https://is1-ssl.mzstatic.com/image/thumb/Purple211/v4/a4/e5/App_Icon-marketing.lsr/512x512bb.jpg","keep the listed image if the resized image is unavailable");
    auto alternate=ascii(R"({"results":[{"bundleId":"com.netflix.Netflix","artworkUrl512":"https://is1-ssl.mzstatic.com/image/thumb/mobile.png/512x512bb.jpg","appletvScreenshotUrls":["x"]},{"bundleId":"com.netflix.Netflix","artworkUrl512":"https://is1-ssl.mzstatic.com/image/thumb/mobile.png/512x512bb.jpg","artworkUrl100":"https://is1-ssl.mzstatic.com/image/thumb/TV.lsr/100x100bb.jpg"}]})");
    check(parse_app_artwork(alternate,"com.netflix.Netflix",all).url=="https://is1-ssl.mzstatic.com/image/thumb/TV.lsr/320x192bb.jpg","prefer layered TV artwork across records and URL sizes");
    check(parse_app_artwork(valid,"com.unknown.app",all).url.empty(),"fallback requires matching bundle ID");
    auto mobile=ascii(R"({"results":[{"bundleId":"com.netflix.Netflix","artworkUrl512":"https://is1-ssl.mzstatic.com/image/thumb/mobile.png/512x512bb.jpg"}]})");
    check(parse_app_artwork(mobile,"com.netflix.Netflix",tv).url.empty(),"TV lookup requires tvOS evidence");
    check(parse_app_artwork(mobile,"com.netflix.Netflix",all).url=="https://is1-ssl.mzstatic.com/image/thumb/mobile.png/256x256bb.jpg","general catalog supplies a square icon for the same app");
    check(is_apple_system_bundle("Com.Apple.TVSettings")&&!is_apple_system_bundle("com.applesoft.tv"),"system bundle prefix");
    for(const char* url:{"https://evil.mzstatic.com.evil.com/image/thumb/Test.lsr/512x512bb.jpg","https://evil.com/image/thumb/Test.lsr/512x512bb.jpg","http://is1.mzstatic.com/image/thumb/Test.lsr/512x512bb.jpg","https://evil.com@is1.mzstatic.com/image/thumb/Test.lsr/512x512bb.jpg","https://is1.mzstatic.com/image/thumb/../../../Test.lsr/512x512bb.jpg?evil"}){
        auto s=std::string("{\"results\":[{\"bundleId\":\"com.netflix.Netflix\",\"artworkUrl512\":\"")+url+"\"}]}";
        check(parse_app_artwork(ascii(s),"com.netflix.Netflix",all).url.empty(),"reject untrusted URL");
    }
    check(app_artwork_lookup_url("com.netflix.Netflix","gb",tv)=="https://itunes.apple.com/lookup?entity=tvSoftware&country=gb&bundleId=com.netflix.Netflix","TV lookup uses configured storefront");
    check(app_artwork_lookup_url("com.netflix.Netflix","us",all)=="https://itunes.apple.com/lookup?country=us&bundleId=com.netflix.Netflix","general lookup uses the same bundle");
    check(app_artwork_lookup_url("../file","us",all).empty()&&app_artwork_lookup_url("com.example.app","&x",all).empty(),"reject injection");
    check(parse_app_artwork(ascii(std::string(40,'[')+std::string(40,']')),"com.netflix.Netflix",all).url.empty(),"reject depth");
    auto malformed=valid;malformed.push_back('x');check(parse_app_artwork(malformed,"com.netflix.Netflix",all).url.empty(),"reject trailing data");
    ArtworkImage square{4,4,Bytes(4*4*4)};
    for(unsigned y=0;y<4;++y)for(unsigned x=0;x<4;++x){
        const auto offset=(y*4+x)*4;
        square.rgba[offset]=y*80;square.rgba[offset+1]=x*80;square.rgba[offset+3]=255;
    }
    auto uncropped=square;
    prepare_artwork_tile(square);
    check(square.width==artwork_tile_width&&square.height==artwork_tile_height,"prepared tile dimensions");
    auto pixel=[&](unsigned x,unsigned y){return square.rgba.data()+(y*square.width+x)*4;};
    const auto middle=square.width/2;
    check(pixel(0,0)[3]==0&&pixel(middle,0)[3]==255,"rounded corners stay transparent");
    check(pixel(middle,0)[0]==25&&pixel(middle,square.height-1)[0]==215,"square art center-crops without stretching");
    check(pixel(0,square.height/2)[1]==0&&pixel(square.width-1,square.height/2)[1]==240,"artwork covers the full tile width");
    prepare_artwork_tile(uncropped,true);
    auto fitted=[&](unsigned x,unsigned y,unsigned channel){return uncropped.rgba[(y*uncropped.width+x)*4+channel];};
    check(fitted(middle,0,0)==0&&fitted(middle,uncropped.height-1,0)==240,"square store art keeps its full height");
    check(fitted(0,uncropped.height/2,1)==0&&fitted(uncropped.width-1,uncropped.height/2,1)==240&&
          fitted(0,uncropped.height/2,3)==255,"extended edges fill the tile without clipping rounded corners");
    std::cout<<"tvOS artwork tests passed\n";return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}}
