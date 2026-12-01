#include "atv/artwork.hpp"
#include "picojson.h"
#include <cstdio>
#ifdef __vita__
#include <jpeglib.h>
#include <png.h>
#include <setjmp.h>
#endif
#include <cstdlib>
#include <cstring>
#include <algorithm>
#include <cmath>
#include <memory>
namespace atv {
namespace {
bool alpha(char c){return (c>='a'&&c<='z')||(c>='A'&&c<='Z');}
bool digit(char c){return c>='0'&&c<='9';}
char lower(char c){return c>='A'&&c<='Z'?char(c+('a'-'A')):c;}
bool same_bundle(const std::string& a,const std::string& b){
    return std::equal(a.begin(),a.end(),b.begin(),b.end(),[](char x,char y){return lower(x)==lower(y);});
}
std::string str(const picojson::value& obj,const char* key){
    if(!obj.is<picojson::object>())return {};
    auto& v=obj.get(key);if(!v.is<std::string>()||v.get<std::string>().size()>2048)return {};
    return v.get<std::string>();
}
// Bound nesting before calling the recursive JSON parser.
bool bounded_json(const Bytes& data){
    bool quoted=false,escaped=false;unsigned depth=0,nodes=0;
    for(auto c:data){
        if(quoted){if(escaped)escaped=false;else if(c=='\\')escaped=true;else if(c=='"')quoted=false;continue;}
        if(c=='"'){quoted=true;if(++nodes>20000)return false;}
        else if(c=='{'||c=='['){if(++depth>32||++nodes>20000)return false;}
        else if(c=='}'||c==']'){if(!depth)return false;--depth;}
        else if(c==','&&++nodes>20000)return false;
    }
    return !quoted&&!depth;
}
bool allowed_url(const std::string& url){
    const std::string prefix="https://";
    if(url.compare(0,prefix.size(),prefix)!=0||url.size()>2048)return false;
    auto end=url.find('/',prefix.size());if(end==std::string::npos)return false;
    auto host=url.substr(prefix.size(),end-prefix.size());
    const std::string suffix=".mzstatic.com";
    if(host.size()<=suffix.size()||host.compare(host.size()-suffix.size(),suffix.size(),suffix)!=0)return false;
    if(!std::all_of(host.begin(),host.end(),[](char c){return alpha(c)||digit(c)||c=='-'||c=='.';}))return false;
    if(url.compare(end,13,"/image/thumb/")!=0)return false;
    // Restrict to ordinary CDN paths; no queries, fragments, escapes or credentials.
    return std::all_of(url.begin()+end,url.end(),[](char c){return alpha(c)||digit(c)||c=='/'||c=='-'||c=='_'||c=='.';});
}
#ifdef __vita__
struct JpegError {jpeg_error_mgr pub;jmp_buf jump;};
struct DecodeState {jpeg_decompress_struct c;JpegError err;unsigned char* pixels;bool created;};
void jpeg_fail(j_common_ptr c){longjmp(reinterpret_cast<JpegError*>(c->err)->jump,1);}
void jpeg_message(j_common_ptr c,int level){if(level<0)jpeg_fail(c);}
#endif
}
bool valid_bundle_id(const std::string& b){
    return !b.empty()&&b.size()<=200&&b.front()!='.'&&b.back()!='.'&&b.find('.')!=std::string::npos&&b.find("..")==std::string::npos&&
        std::all_of(b.begin(),b.end(),[](char c){return alpha(c)||digit(c)||c=='.'||c=='-'||c=='_';});
}
bool valid_store_country(const std::string& c){return c.size()==2&&alpha(c[0])&&alpha(c[1]);}
bool is_apple_system_bundle(const std::string& id){return same_bundle(id.substr(0,10),"com.apple.");}
std::string app_artwork_lookup_url(const std::string& bundle,const std::string& country,ArtworkCatalog catalog){
    if(!valid_bundle_id(bundle)||!valid_store_country(country))return {};
    return std::string("https://itunes.apple.com/lookup?")+(catalog==ArtworkCatalog::Television?"entity=tvSoftware&":"")+
        "country="+country+"&bundleId="+bundle;
}
AppArtwork parse_app_artwork(const Bytes& data,const std::string& expected,ArtworkCatalog catalog){
    if(!valid_bundle_id(expected)||data.empty()||data.size()>512*1024||!bounded_json(data))return {};
    picojson::value root;std::string error;
    auto end=picojson::parse(root,data.begin(),data.end(),&error);
    if(!error.empty()||!root.is<picojson::object>()||!std::all_of(end,data.end(),[](uint8_t c){return c==' '||c=='\n'||c=='\r'||c=='\t';}))return {};
    auto& results=root.get("results");
    if(!results.is<picojson::array>())return {};
    auto& array=results.get<picojson::array>();
    AppArtwork best;best.catalog_valid=true;
    int best_rank=0;
    for(size_t i=0;i<array.size()&&i<128;++i){
        auto& item=array[i];
        if(!same_bundle(str(item,"bundleId"),expected))continue;
        auto& screenshots=item.get("appletvScreenshotUrls");
        const bool has_tv_screenshots=screenshots.is<picojson::array>()&&!screenshots.get<picojson::array>().empty();
        for(const char* key:{"artworkUrl512","artworkUrl100","artworkUrl60"}){
            auto original=str(item,key);
            const bool layered=original.find(".lsr/")!=std::string::npos;
            const bool tv_art=layered||has_tv_screenshots;
            const int rank=layered?3:tv_art?2:1;
            if(rank<=best_rank||(!tv_art&&catalog==ArtworkCatalog::Television)||!allowed_url(original))continue;
            auto resized=original.substr(0,original.rfind('/')+1)+(tv_art?"320x192bb.jpg":"256x256bb.jpg");
            best={expected,str(item,"trackName"),std::move(resized),std::move(original),true};
            best_rank=rank;
            if(layered)return best;
        }
    }
    return best;
}
uint8_t rounded_artwork_alpha(float x,float y,int width,int height,int radius){
    if(x<0||y<0||x>=width||y>=height)return 0;
    const float dx=radius-std::min(x,width-x),dy=radius-std::min(y,height-y);
    if(dx<=0||dy<=0)return 255;
    return uint8_t(255*std::clamp(radius+.5f-std::sqrt(dx*dx+dy*dy),0.0f,1.0f)+.5f);
}
void prepare_artwork_tile(ArtworkImage& image,bool keep_full_image){
    if(!image.width||!image.height||image.width>512||image.height>512||
       image.rgba.size()!=size_t(image.width)*image.height*4){image={};return;}
    // Keep square store art intact and extend its edges to fill the wide tile.
    ArtworkImage tile{artwork_tile_width,artwork_tile_height,Bytes(artwork_tile_width*artwork_tile_height*4)};
    const float horizontal=float(image.width)/tile.width,vertical=float(image.height)/tile.height;
    const float scale=keep_full_image?std::max(horizontal,vertical):std::min(horizontal,vertical);
    auto source_pixel=[&](int x,int y){return &image.rgba[(size_t(y)*image.width+x)*4];};
    for(int y=0;y<artwork_tile_height;++y){
        const float sy=std::clamp((y+.5f-tile.height*.5f)*scale+image.height*.5f-.5f,0.f,float(image.height-1));
        const int y0=int(sy),y1=std::min(y0+1,int(image.height)-1);
        for(int x=0;x<artwork_tile_width;++x){
            auto pixel=&tile.rgba[(size_t(y)*tile.width+x)*4];
            const float sx=std::clamp((x+.5f-tile.width*.5f)*scale+image.width*.5f-.5f,0.f,float(image.width-1));
            const int x0=int(sx),x1=std::min(x0+1,int(image.width)-1);
            const auto top_left=source_pixel(x0,y0),top_right=source_pixel(x1,y0);
            const auto bottom_left=source_pixel(x0,y1),bottom_right=source_pixel(x1,y1);
            for(int c=0;c<4;++c){
                const float top=top_left[c]+(top_right[c]-top_left[c])*(sx-x0);
                const float bottom=bottom_left[c]+(bottom_right[c]-bottom_left[c])*(sx-x0);
                pixel[c]=uint8_t(top+(bottom-top)*(sy-y0)+.5f);
            }
            pixel[3]=uint8_t(pixel[3]*rounded_artwork_alpha(x+.5f,y+.5f,tile.width,tile.height,artwork_tile_radius)/255);
        }
    }
    image=std::move(tile);
}
#ifdef __vita__
bool decode_artwork_jpeg(const Bytes& input,ArtworkImage& out){
    out={};
    if(input.size()<4||input.size()>512*1024||input[0]!=0xff||input[1]!=0xd8)return false;
    // C allocation makes cleanup predictable even when libjpeg longjmps.
    auto* s=static_cast<DecodeState*>(std::calloc(1,sizeof(DecodeState)));if(!s)return false;
    s->c.err=jpeg_std_error(&s->err.pub);s->err.pub.error_exit=jpeg_fail;s->err.pub.emit_message=jpeg_message;
    if(setjmp(s->err.jump)){
        if(s->created)jpeg_destroy_decompress(&s->c);
        std::free(s->pixels);std::free(s);return false;
    }
    s->created=true;jpeg_create_decompress(&s->c);
    jpeg_mem_src(&s->c,const_cast<unsigned char*>(input.data()),static_cast<unsigned long>(input.size()));
    jpeg_read_header(&s->c,TRUE);
    if(!s->c.image_width||!s->c.image_height||s->c.image_width>512||s->c.image_height>512)jpeg_fail(reinterpret_cast<j_common_ptr>(&s->c));
    s->c.out_color_space=JCS_EXT_RGBA;
    jpeg_start_decompress(&s->c);
    const unsigned w=s->c.output_width,h=s->c.output_height;
    if(!w||!h||w>512||h>512||s->c.output_components!=4)jpeg_fail(reinterpret_cast<j_common_ptr>(&s->c));
    s->pixels=static_cast<unsigned char*>(std::malloc(size_t(w)*h*4));
    if(!s->pixels)jpeg_fail(reinterpret_cast<j_common_ptr>(&s->c));
    while(s->c.output_scanline<h){
        JSAMPROW row=s->pixels+size_t(s->c.output_scanline)*w*4;
        if(jpeg_read_scanlines(&s->c,&row,1)!=1)jpeg_fail(reinterpret_cast<j_common_ptr>(&s->c));
    }
    jpeg_finish_decompress(&s->c);jpeg_destroy_decompress(&s->c);
    try{out.rgba.assign(s->pixels,s->pixels+size_t(w)*h*4);out.width=w;out.height=h;}
    catch(...){std::free(s->pixels);std::free(s);throw;}
    std::free(s->pixels);std::free(s);return true;
}
bool decode_media_artwork(const Bytes& bytes,ArtworkImage& out){
    if(bytes.size()<8||bytes.size()>512*1024)return false;
    if(bytes[0]==0xff&&bytes[1]==0xd8)return decode_artwork_jpeg(bytes,out);
    if(png_sig_cmp(bytes.data(),0,8)!=0)return false;
    png_image image{};
    image.version=PNG_IMAGE_VERSION;
    struct Cleanup { png_image& image; ~Cleanup(){png_image_free(&image);} } cleanup{image};
    if(!png_image_begin_read_from_memory(&image,bytes.data(),bytes.size())||
       !image.width||!image.height||image.width>512||image.height>512)return false;
    image.format=PNG_FORMAT_RGBA;
    ArtworkImage result{image.width,image.height,Bytes(size_t(image.width)*image.height*4)};
    if(!png_image_finish_read(&image,nullptr,result.rgba.data(),0,nullptr))return false;
    out=std::move(result);
    return true;
}
#endif
}
