#pragma once
#include "atv/artwork.hpp"
#include "atv/crypto.hpp"
#include <psp2/io/stat.h>
#include <psp2/io/fcntl.h>
#include <psp2/rtc.h>
#include <psp2/kernel/threadmgr.h>
#include <curl/curl.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <atomic>
#include <deque>
#include <set>
#include <algorithm>
#include <stdexcept>
#include <memory>
#include <optional>
#include <cerrno>
namespace atv {
// Use kernel I/O handles rather than newlib's shared descriptor table.
// In 0.18 the local artwork worker crashed in _lseek_r after __vita_fd_grab
// returned null while another thread was downloading artwork.
class ArtworkFile {
    SceUID fd;
public:
    explicit ArtworkFile(SceUID handle):fd(handle){}
    ~ArtworkFile(){if(fd>=0)sceIoClose(fd);}
    ArtworkFile(const ArtworkFile&)=delete;
    ArtworkFile& operator=(const ArtworkFile&)=delete;
    SceUID get()const{return fd;}
    int close(){auto old=fd;fd=-1;return old>=0?sceIoClose(old):old;}
};
inline Bytes read_artwork_file(const std::string& path,size_t limit=512*1024){
    ArtworkFile file(sceIoOpen(path.c_str(),SCE_O_RDONLY,0));
    if(file.get()<0)return {};
    SceIoStat st{};
    if(sceIoGetstatByFd(file.get(),&st)<0||st.st_size<=0||
       static_cast<uint64_t>(st.st_size)>limit)return {};
    Bytes bytes(static_cast<size_t>(st.st_size));
    size_t offset=0;
    while(offset<bytes.size()){
        auto n=sceIoRead(file.get(),bytes.data()+offset,bytes.size()-offset);
        if(n<=0||static_cast<size_t>(n)>bytes.size()-offset)return {};
        offset+=static_cast<size_t>(n);
    }
    return bytes;
}
inline int write_artwork_file(const std::string& path,const void* data,size_t size,bool append=false){
    ArtworkFile file(sceIoOpen(path.c_str(),SCE_O_WRONLY|SCE_O_CREAT|(append?SCE_O_APPEND:SCE_O_TRUNC),0666));
    if(file.get()<0)return file.get();
    auto p=static_cast<const uint8_t*>(data);
    while(size){
        auto n=sceIoWrite(file.get(),p,size);
        if(n<=0||static_cast<size_t>(n)>size)return n<0?n:-1;
        p+=n;size-=n;
    }
    return file.close();
}
inline void write_artwork_log(const char* path,const std::string& line,bool append=true){
    auto text=line+"\n";write_artwork_file(path,text.data(),text.size(),append);
}
inline bool native_exists(const std::string& path){
    SceIoStat st{};return sceIoGetstat(path.c_str(),&st)>=0;
}
// Set once before workers start. Release builds do not write routine diagnostics.
inline bool diagnostics_enabled=false;
// Keep a previously validated backup if recovering from an interrupted commit.
// Callers serialize writes to the same path.
inline bool native_replace(const std::string& path,const Bytes& bytes,bool preserve_backup=false){
    const auto tmp=path+".tmp",bak=path+".bak";
    if(write_artwork_file(tmp,bytes.data(),bytes.size())<0||
       (!bytes.empty()&&read_artwork_file(tmp,bytes.size())!=bytes)){
        sceIoRemove(tmp.c_str());return false;
    }
    const bool had=native_exists(path);
    bool moved=false;
    if(had){
        if(preserve_backup&&native_exists(bak)){
            if(sceIoRemove(path.c_str())<0){sceIoRemove(tmp.c_str());return false;}
        }else{
            if(native_exists(bak)&&sceIoRemove(bak.c_str())<0){sceIoRemove(tmp.c_str());return false;}
            if(sceIoRename(path.c_str(),bak.c_str())<0){sceIoRemove(tmp.c_str());return false;}
            moved=true;
        }
    }
    if(sceIoRename(tmp.c_str(),path.c_str())<0){
        if(moved)sceIoRename(bak.c_str(),path.c_str());
        sceIoRemove(tmp.c_str());return false;
    }
    if(!bytes.empty()&&read_artwork_file(path,bytes.size())!=bytes){
        sceIoRemove(path.c_str());
        if(moved)sceIoRename(bak.c_str(),path.c_str());
        return false;
    }
    // Retain a backup of the previous known-good configuration.
    return true;
}
// OpenSSL 1.0.x requires application-owned static locks for concurrent crypto.
class ArtworkTls {
    static inline pthread_mutex_t* locks=nullptr;
    int count=0;
    bool curl_ready=false;
    static void locking(int mode,int n,const char*,int){if(mode&CRYPTO_LOCK)pthread_mutex_lock(&locks[n]);else pthread_mutex_unlock(&locks[n]);}
    static unsigned long thread_id(){return static_cast<unsigned long>(sceKernelGetThreadId());}
public:
    ArtworkTls(){
        count=CRYPTO_num_locks();if(count<=0)return;
        locks=new pthread_mutex_t[count];
        int initialized=0;
        for(;initialized<count;++initialized)if(pthread_mutex_init(&locks[initialized],nullptr)!=0)break;
        if(initialized!=count){while(initialized)pthread_mutex_destroy(&locks[--initialized]);delete[] locks;locks=nullptr;count=0;return;}
        CRYPTO_set_id_callback(thread_id);CRYPTO_set_locking_callback(locking);
        try{
            auto entropy=random_bytes(48);RAND_seed(entropy.data(),int(entropy.size()));
            curl_ready=curl_global_init(CURL_GLOBAL_DEFAULT)==CURLE_OK;
        }catch(...){curl_ready=false;}
    }
    bool ready()const{return curl_ready;}
    bool thread_safe()const{return locks!=nullptr;}
    ~ArtworkTls(){
        if(curl_ready)curl_global_cleanup();
        if(locks){CRYPTO_set_locking_callback(nullptr);CRYPTO_set_id_callback(nullptr);
            for(int i=0;i<count;++i)pthread_mutex_destroy(&locks[i]);delete[] locks;locks=nullptr;}
    }
};
class ArtworkWorker {
    struct Lock {pthread_mutex_t& m;explicit Lock(pthread_mutex_t& x):m(x){pthread_mutex_lock(&m);}~Lock(){pthread_mutex_unlock(&m);}};
    struct Request {std::string bundle;bool refresh=false;};
public:
    struct Result {std::string bundle;ArtworkImage image;std::string source;bool retry=false;bool final=true;};
private:
    pthread_t thread{},download_thread{};
    bool download_started=false;
    pthread_mutex_t mutex{},log_mutex{};
    pthread_cond_t wake{};
    std::atomic<bool> stopping{false};
    bool network=false;
    std::deque<Request> queue,downloads;
    std::deque<Result> completed;
    std::set<std::string> pending,desired;
    std::string country="us";
    static constexpr const char* cache="ux0:data/apple-tv-remote/artwork-cache";
    static constexpr const char* overrides="ux0:data/apple-tv-remote/artwork-overrides";
    static std::string cache_path(const std::string& id){return std::string(cache)+"/"+hex(sha512(ascii(id)))+".jpg";}
    std::string negative_path(const std::string& id)const{return cache_path(id)+"."+country+".missing";}
    bool recent_missing(const std::string& id)const{
        SceIoStat st{};SceRtcTick m{},now{};
        return sceIoGetstat(negative_path(id).c_str(),&st)>=0&&
            sceRtcGetTick(&st.st_mtime,&m)>=0&&sceRtcGetCurrentTick(&now)>=0&&
            now.tick>=m.tick&&now.tick-m.tick<24ULL*60*60*1000000;
    }
    static Bytes read(const std::string& path){
        return read_artwork_file(path);
    }
    bool save(const std::string& path,const Bytes& bytes){
        auto tmp=path+".tmp";
        auto written=write_artwork_file(tmp,bytes.data(),bytes.size());
        if(written<0){log("CACHE WRITE FAILED (native write): "+path+" code="+std::to_string(written));sceIoRemove(tmp.c_str());return false;}
        if(read(tmp)!=bytes){log("CACHE WRITE FAILED (temporary readback): "+path);sceIoRemove(tmp.c_str());return false;}
        // Preserve the old image until a complete, verified replacement exists.
        auto backup=path+".bak";
        SceIoStat stat{};
        bool had=sceIoGetstat(path.c_str(),&stat)>=0;
        if(had){
            sceIoRemove(backup.c_str());
            auto rc=sceIoRename(path.c_str(),backup.c_str());
            if(rc<0){log("CACHE WRITE FAILED (backup): "+path+" code="+std::to_string(rc));sceIoRemove(tmp.c_str());return false;}
        }
        auto rc=sceIoRename(tmp.c_str(),path.c_str());
        if(rc<0||read(path)!=bytes){
            log("CACHE WRITE FAILED (commit/readback): "+path+" code="+std::to_string(rc));
            if(rc>=0)sceIoRemove(path.c_str());
            if(had)sceIoRename(backup.c_str(),path.c_str());
            sceIoRemove(tmp.c_str());return false;
        }
        sceIoRemove(backup.c_str());
        log("CACHE SAVED "+path+" bytes="+std::to_string(bytes.size()));return true;
    }
    void log(const std::string& line){if(!diagnostics_enabled)return;Lock lock(log_mutex);write_artwork_log("ux0:data/apple-tv-remote/artwork.log",line);}
    static size_t write_cb(char* ptr,size_t size,size_t count,void* userdata){
        auto& bytes=*static_cast<Bytes*>(userdata);
        if(size&&count>SIZE_MAX/size)return 0;size_t n=size*count;
        if(n>512*1024-bytes.size())return 0;
        try{bytes.insert(bytes.end(),ptr,ptr+n);return n;}catch(...){return 0;}
    }
    static int progress(void* self,curl_off_t,curl_off_t,curl_off_t,curl_off_t){return static_cast<ArtworkWorker*>(self)->stopping.load()?1:0;}
    // An empty response is a catalog/CDN miss. No response means the request failed.
    std::optional<Bytes> fetch(const std::string& url,const std::string& context){
        if(!network||stopping.load()||url.empty())return {};
        std::unique_ptr<CURL,decltype(&curl_easy_cleanup)> c(curl_easy_init(),curl_easy_cleanup);
        if(!c)return {};
        Bytes out;
        auto h=c.get();
        if(curl_easy_setopt(h,CURLOPT_URL,url.c_str())!=CURLE_OK||
           curl_easy_setopt(h,CURLOPT_PROTOCOLS_STR,"https")!=CURLE_OK||
           curl_easy_setopt(h,CURLOPT_FOLLOWLOCATION,0L)!=CURLE_OK||
           curl_easy_setopt(h,CURLOPT_SSL_VERIFYPEER,1L)!=CURLE_OK||
           curl_easy_setopt(h,CURLOPT_SSL_VERIFYHOST,2L)!=CURLE_OK||
           curl_easy_setopt(h,CURLOPT_SSLVERSION,CURL_SSLVERSION_TLSv1_2)!=CURLE_OK||
           curl_easy_setopt(h,CURLOPT_CAINFO,"app0:assets/certs/cacert.pem")!=CURLE_OK){
            log(context+" HTTPS verification configuration failed");return {};
        }
        curl_easy_setopt(h,CURLOPT_NOSIGNAL,1L);
        curl_easy_setopt(h,CURLOPT_CONNECTTIMEOUT_MS,4000L);
        curl_easy_setopt(h,CURLOPT_TIMEOUT_MS,8000L);
        curl_easy_setopt(h,CURLOPT_MAXFILESIZE_LARGE,curl_off_t(512*1024));
        curl_easy_setopt(h,CURLOPT_USERAGENT,"VitaRemote/1.0");
        curl_easy_setopt(h,CURLOPT_WRITEFUNCTION,write_cb);
        curl_easy_setopt(h,CURLOPT_WRITEDATA,&out);
        curl_easy_setopt(h,CURLOPT_NOPROGRESS,0L);
        curl_easy_setopt(h,CURLOPT_XFERINFOFUNCTION,progress);
        curl_easy_setopt(h,CURLOPT_XFERINFODATA,this);
        auto rc=curl_easy_perform(h);long code=0;curl_easy_getinfo(h,CURLINFO_RESPONSE_CODE,&code);
        if(rc==CURLE_OK&&code==404)return Bytes{};
        if(rc!=CURLE_OK||code!=200){if(!stopping.load())log(context+" HTTPS failed: "+curl_easy_strerror(rc)+" / "+std::to_string(code));return {};}
        return out;
    }
    bool download(const Request& req,const std::string& path,Result& result){
        std::set<std::string> tried_urls;
        bool found_artwork=false;
        const auto us=std::string("us");
        for(auto catalog:{ArtworkCatalog::Television,ArtworkCatalog::AllApps}){
            const bool tv=catalog==ArtworkCatalog::Television;
            for(const auto& storefront:{country,us}){
                const auto context=req.bundle+(tv?" tvOS ":" App Store ")+storefront;
                auto listing=fetch(app_artwork_lookup_url(req.bundle,storefront,catalog),context);
                if(!listing){result.retry=true;return false;}
                const auto art=parse_app_artwork(*listing,req.bundle,catalog);
                if(!listing->empty()&&!art.catalog_valid){
                    result.retry=true;log(context+" malformed catalog response");return false;
                }
                if(art.url.empty())log(context+" has no matching artwork");
                for(const auto& url:{art.url,art.original_url}){
                    if(url.empty()||!tried_urls.insert(url).second)continue;
                    found_artwork=true;
                    auto bytes=fetch(url,context+" image");
                    if(!bytes){result.retry=true;return false;}
                    if(decode_media_artwork(*bytes,result.image)){
                        if(!save(path,*bytes))result.retry=true;
                        else sceIoRemove(negative_path(req.bundle).c_str());
                        result.source=tv?"tvOS ":"App Store ";
                        result.source+=storefront;
                        return true;
                    }
                    log(context+" image is missing or unreadable");
                }
                if(country==us)break;
            }
        }
        // Don't treat network failures or undecodable artwork as a catalog miss.
        if(found_artwork)result.retry=true;
        else if(!stopping.load()){
            const auto missing=negative_path(req.bundle);
            if(write_artwork_file(missing,"1",1)>=0)log(req.bundle+" NEGATIVE CACHE SAVED");
        }
        return false;
    }
    Result resolve_local(const Request& req){
        Result result;result.bundle=req.bundle;
        auto manual=read(std::string(overrides)+"/"+req.bundle+".jpg");
        if(decode_artwork_jpeg(manual,result.image)){result.source="override";return result;}
        auto path=cache_path(req.bundle);
        auto cached=read(path);
        ArtworkImage old;bool have=decode_media_artwork(cached,old);
        if(!have){
            if(!cached.empty())log(req.bundle+" CACHE CORRUPT "+path);
            auto backup=read(path+".bak");have=decode_media_artwork(backup,old);
            if(have)log(req.bundle+" CACHE BACKUP HIT");
        }
        if(have){
            result.image=std::move(old);result.source="cache";
            log(req.bundle+" CACHE HIT "+path);
        }else{
            log(req.bundle+" CACHE MISS "+path);
            result.source=is_apple_system_bundle(req.bundle)?"bundled system artwork":"unavailable";
        }
        return result;
    }
    void prepare(Result& result){
        if(!result.image.rgba.empty()){
            const bool preserve=result.source!="override"&&result.image.width*10<result.image.height*14;
            prepare_artwork_tile(result.image,preserve);
        }
    }
    void run_local(){
        while(!stopping.load()){
            Request request;
            {Lock lock(mutex);
                while(!stopping.load()&&(queue.empty()||completed.size()>=6))pthread_cond_wait(&wake,&mutex);
                if(stopping.load())break;
                request=std::move(queue.front());queue.pop_front();}
            Result result;result.bundle=request.bundle;result.source="unavailable";
            try{
                result=resolve_local(request);
                prepare(result);
                const bool negative=!request.refresh&&result.image.rgba.empty()&&recent_missing(request.bundle);
                if(negative){result.source="negative cache";log(request.bundle+" NEGATIVE CACHE HIT");}
                const bool needs_network=!negative&&artwork_needs_download(network,is_apple_system_bundle(request.bundle),
                    result.source=="override",!result.image.rgba.empty(),request.refresh);
                // Existing artwork is served immediately, independent of network activity.
                if(needs_network){
                    Lock lock(mutex);
                    if(!stopping.load()&&desired.count(request.bundle)){
                        if(!result.image.rgba.empty()){result.final=false;completed.push_back(std::move(result));}
                        downloads.push_back(std::move(request));
                        pthread_cond_broadcast(&wake);
                        continue;
                    }
                }
                log(request.bundle+": "+result.source);
            }catch(const std::exception& e){
                result.image={};result.retry=true;
                log(request.bundle+" artwork error: "+e.what());
            }
            {Lock lock(mutex);if(!stopping.load())completed.push_back(std::move(result));}
        }
    }
    void run_download(){
        while(!stopping.load()){
            Request request;
            {Lock lock(mutex);
                while(!stopping.load()&&(downloads.empty()||completed.size()>=6))pthread_cond_wait(&wake,&mutex);
                if(stopping.load())break;
                request=std::move(downloads.front());downloads.pop_front();}
            Result result;result.bundle=request.bundle;result.source="unavailable";
            try{
                log(request.bundle+" NETWORK LOOKUP");
                if(download(request,cache_path(request.bundle),result))prepare(result);
                else result.image={};
                log(request.bundle+": "+result.source);
            }catch(const std::exception& e){
                result.image={};result.retry=true;log(request.bundle+" download error: "+e.what());
            }
            {Lock lock(mutex);if(!stopping.load())completed.push_back(std::move(result));}
        }
    }
    static void* entry(void* self){static_cast<ArtworkWorker*>(self)->run_local();return nullptr;}
    static void* download_entry(void* self){static_cast<ArtworkWorker*>(self)->run_download();return nullptr;}
public:
    explicit ArtworkWorker(bool enable_network):network(enable_network){
        const auto cache_mkdir=sceIoMkdir(cache,0777);sceIoMkdir(overrides,0777);
        {auto bytes=read_artwork_file("ux0:data/apple-tv-remote/artwork-country.txt",128);
            std::string c(bytes.begin(),bytes.end());auto start=c.find_first_not_of(" \t\r\n");
            if(start!=std::string::npos){auto end=c.find_first_of(" \t\r\n",start);c=c.substr(start,end==std::string::npos?end:end-start);if(valid_store_country(c))country=c;}}
        for(auto& c:country)if(c>='A'&&c<='Z')c=char(c+('a'-'A'));
        {SceIoStat st{};if(sceIoGetstat("ux0:data/apple-tv-remote/artwork-offline.txt",&st)>=0)network=false;}
        if(diagnostics_enabled)write_artwork_log("ux0:data/apple-tv-remote/artwork.log",std::string("Artwork lookup: ")+(network?"online":"offline")+", storefront "+country,false);
        if(pthread_mutex_init(&mutex,nullptr)!=0)throw std::runtime_error("Artwork mutex failed");
        if(pthread_mutex_init(&log_mutex,nullptr)!=0){pthread_mutex_destroy(&mutex);throw std::runtime_error("Artwork log mutex failed");}
        if(pthread_cond_init(&wake,nullptr)!=0){pthread_mutex_destroy(&log_mutex);pthread_mutex_destroy(&mutex);throw std::runtime_error("Artwork wake condition failed");}
        SceIoStat cache_stat{};
        if(sceIoGetstat(cache,&cache_stat)<0)log("CACHE DIRECTORY UNAVAILABLE code="+std::to_string(cache_mkdir));
        else log(std::string("CACHE DIRECTORY READY ")+cache);
        pthread_attr_t attr;if(pthread_attr_init(&attr)!=0){pthread_cond_destroy(&wake);pthread_mutex_destroy(&log_mutex);pthread_mutex_destroy(&mutex);throw std::runtime_error("Artwork thread attributes failed");}
        int r=pthread_attr_setstacksize(&attr,256*1024);
        if(!r&&network){
            download_started=pthread_create(&download_thread,&attr,download_entry,this)==0;
            if(!download_started){network=false;log("Artwork download worker unavailable; using cache only");}
        }
        if(!r)r=pthread_create(&thread,&attr,entry,this);
        pthread_attr_destroy(&attr);
        if(r){{Lock lock(mutex);stopping.store(true);pthread_cond_broadcast(&wake);}if(download_started)pthread_join(download_thread,nullptr);pthread_cond_destroy(&wake);pthread_mutex_destroy(&log_mutex);pthread_mutex_destroy(&mutex);throw std::runtime_error("Artwork thread failed");}
    }
    ~ArtworkWorker(){{Lock lock(mutex);stopping.store(true);pthread_cond_broadcast(&wake);}pthread_join(thread,nullptr);if(download_started)pthread_join(download_thread,nullptr);pthread_cond_destroy(&wake);pthread_mutex_destroy(&log_mutex);pthread_mutex_destroy(&mutex);}
    bool request(const std::string& bundle,bool refresh=false){
        if(!valid_bundle_id(bundle))return false;
        Lock lock(mutex);if(pending.count(bundle))return true;
        if(pending.size()>=12)return false;
        pending.insert(bundle);queue.push_back({bundle,refresh});pthread_cond_broadcast(&wake);return true;
    }
    // Keep queued (not yet started) work relevant to the current launcher window.
    // An in-flight transfer may finish and populate the persistent cache.
    std::vector<std::string> prioritize(const std::vector<std::string>& order){
        Lock lock(mutex);
        desired=std::set<std::string>(order.begin(),order.end());
        std::vector<std::string> dropped;
        auto reorder=[&](std::deque<Request>& jobs){
            std::deque<Request> next;
            for(const auto& bundle:order){
                auto it=std::find_if(jobs.begin(),jobs.end(),[&](const Request& r){return r.bundle==bundle;});
                if(it!=jobs.end()){next.push_back(std::move(*it));jobs.erase(it);}
            }
            for(const auto& req:jobs){
                dropped.push_back(req.bundle);
                // If a local refresh result is waiting, make it final; keep the
                // pending token until take() so it cannot erase a newer request.
                auto ready=std::find_if(completed.begin(),completed.end(),[&](const Result& r){return r.bundle==req.bundle;});
                if(ready!=completed.end())ready->final=true;
                else pending.erase(req.bundle);
            }
            jobs.swap(next);
        };
        reorder(queue);reorder(downloads);
        return dropped;
    }
    bool take(Result& result){
        Lock lock(mutex);if(completed.empty())return false;
        result=std::move(completed.front());completed.pop_front();if(result.final)pending.erase(result.bundle);pthread_cond_broadcast(&wake);return true;
    }
};
}
