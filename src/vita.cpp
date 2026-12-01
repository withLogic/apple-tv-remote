#include "atv/client.hpp"
#include "atv/airplay.hpp"
#include "atv/crypto.hpp"
#include "atv/discovery.hpp"
#include <psp2/ctrl.h>
#include <psp2/touch.h>
#include <psp2/ime_dialog.h>
#include <psp2/net/net.h>
#include <psp2/net/netctl.h>
#include <psp2/sysmodule.h>
#include <psp2/kernel/processmgr.h>
#include <psp2/io/stat.h>
#include <psp2/io/fcntl.h>
#include <psp2/kernel/threadmgr.h>
#include <psp2/kernel/sysmem.h>
#include <vita2d.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <sstream>
#include <memory>
#include <stdexcept>
#include <string>
#include <cstring>
#include <atomic>
#include <deque>
#include <pthread.h>
#include <cmath>
#include <set>
#include <map>
#include <iomanip>
#include "vita_artwork.hpp"
#include "vita_input.hpp"
using namespace atv;
namespace {
constexpr const char* directory="ux0:data/apple-tv-remote";
constexpr const char* endpoint_path="ux0:data/apple-tv-remote/endpoint.txt";
constexpr const char* creds_path="ux0:data/apple-tv-remote/pair.credentials";
constexpr const char* startup_path="ux0:data/apple-tv-remote/startup.log";
constexpr const char* session_path="ux0:data/apple-tv-remote/session.log";
void session_log(const std::string& stage){
    if(diagnostics_enabled)write_artwork_log(session_path,stage);
}
void startup_log(const char* stage){
    if(!diagnostics_enabled)return;
    std::printf("[atv] %s\n",stage);std::fflush(stdout);
    write_artwork_log(startup_path,stage);
}
void media_log(const std::string& stage,bool new_attempt=false){
    if(diagnostics_enabled)write_artwork_log("ux0:data/apple-tv-remote/now-playing.log",stage,!new_attempt);
}
void fail(const char* label,int code){char b[128];std::snprintf(b,sizeof(b),"%s: 0x%08x",label,unsigned(code));throw std::runtime_error(b);}
class Net {
    std::vector<uint8_t> mem;
    bool own=false,ctl=false,module=false;
public:
    Net(){
        if(sceSysmoduleLoadModule(SCE_SYSMODULE_NET)>=0)module=true;
        mem.resize(1024*1024);SceNetInitParam p{mem.data(),int(mem.size()),0};
        int result=sceNetInit(&p);if(result>=0)own=true;
        else if(uint32_t(result)!=uint32_t(SCE_NET_ERROR_EBUSY)){if(module)sceSysmoduleUnloadModule(SCE_SYSMODULE_NET);fail("Network init",result);}
        result=sceNetCtlInit();if(result>=0)ctl=true;
    }
    ~Net(){if(ctl)sceNetCtlTerm();if(own)sceNetTerm();if(module)sceSysmoduleUnloadModule(SCE_SYSMODULE_NET);}
};
class VitaSocket: public AirPlaySocket {
    int fd=-1,ep=-1;
    const std::atomic<unsigned>& generation;
    unsigned token;
    void close(){if(ep>=0)sceNetEpollDestroy(ep);if(fd>=0)sceNetSocketClose(fd);ep=fd=-1;}
    void wait(uint32_t events,uint64_t deadline){
        SceNetEpollEvent e{};e.events=events|SCE_NET_EPOLLERR|SCE_NET_EPOLLHUP;e.data.fd=fd;
        int r=sceNetEpollControl(ep,SCE_NET_EPOLL_CTL_MOD,fd,&e);if(r<0)fail("Socket poll setup",r);
        for(;;){
            if(generation.load()!=token)throw std::runtime_error("Cancelled");
            uint64_t now=sceKernelGetProcessTimeWide();
            if(now>=deadline)throw std::runtime_error("Network timeout");
            r=sceNetEpollWait(ep,&e,1,int(std::min<uint64_t>(deadline-now,100000)));
            if(r==0)continue;
            if(r<0)fail("Socket poll",r);
            if(!(e.events&events))throw std::runtime_error("Socket disconnected");
            return;
        }
    }
    static bool retry(int r){return uint32_t(r)==uint32_t(SCE_NET_ERROR_EAGAIN)||uint32_t(r)==uint32_t(SCE_NET_ERROR_EWOULDBLOCK);}
public:
    VitaSocket(const std::string& host,unsigned port,const std::atomic<unsigned>& gen,unsigned id):generation(gen),token(id){
        try{
            SceNetSockaddrIn addr{};addr.sin_len=sizeof(addr);addr.sin_family=SCE_NET_AF_INET;addr.sin_port=sceNetHtons(uint16_t(port));
            if(sceNetInetPton(SCE_NET_AF_INET,host.c_str(),&addr.sin_addr)!=1)throw std::runtime_error("Invalid IPv4 address");
            fd=sceNetSocket("atv-companion",SCE_NET_AF_INET,SCE_NET_SOCK_STREAM,0);if(fd<0)fail("Socket",fd);
            int one=1;int r=sceNetSetsockopt(fd,SCE_NET_SOL_SOCKET,SCE_NET_SO_NBIO,&one,sizeof(one));if(r<0)fail("Nonblocking socket",r);
            if(sceNetSetsockopt(fd,SCE_NET_IPPROTO_TCP,SCE_NET_TCP_NODELAY,&one,sizeof(one))<0)
                session_log("TCP_NODELAY unavailable");
            ep=sceNetEpollCreate("atv-poll",0);if(ep<0)fail("Epoll",ep);
            SceNetEpollEvent e{};e.events=SCE_NET_EPOLLOUT;e.data.fd=fd;r=sceNetEpollControl(ep,SCE_NET_EPOLL_CTL_ADD,fd,&e);if(r<0)fail("Epoll add",r);
            r=sceNetConnect(fd,reinterpret_cast<SceNetSockaddr*>(&addr),sizeof(addr));
            if(r<0){
                if(uint32_t(r)!=uint32_t(SCE_NET_ERROR_EINPROGRESS)&&!retry(r))fail("Connect",r);
                wait(SCE_NET_EPOLLOUT,sceKernelGetProcessTimeWide()+10000000);
                int err=0;unsigned n=sizeof(err);r=sceNetGetsockopt(fd,SCE_NET_SOL_SOCKET,SCE_NET_SO_ERROR,&err,&n);
                if(r<0)fail("Connect status",r);if(err)fail("Connect",err);
            }
        }catch(...){close();throw;}
    }
    ~VitaSocket(){close();}
    std::string local_address()const override{
        SceNetSockaddrIn address{};unsigned length=sizeof(address);
        char ip[16]{};
        if(sceNetGetsockname(fd,reinterpret_cast<SceNetSockaddr*>(&address),&length)<0||
           !sceNetInetNtop(SCE_NET_AF_INET,&address.sin_addr,ip,sizeof(ip)))
            throw std::runtime_error("Local socket address unavailable");
        return ip;
    }
    Bytes read_available()override{
        if(generation.load()!=token)throw std::runtime_error("Cancelled");
        Bytes bytes(8192);
        const int n=sceNetRecv(fd,bytes.data(),bytes.size(),0);
        if(retry(n))return {};
        if(n<=0)fail("AirPlay receive",n);
        bytes.resize(size_t(n));return bytes;
    }
    bool readable(){
        SceNetEpollEvent e{};e.events=SCE_NET_EPOLLIN|SCE_NET_EPOLLERR|SCE_NET_EPOLLHUP;e.data.fd=fd;
        int r=sceNetEpollControl(ep,SCE_NET_EPOLL_CTL_MOD,fd,&e);if(r<0)fail("Idle poll setup",r);
        r=sceNetEpollWait(ep,&e,1,0);if(r<0)fail("Idle poll",r);
        if(r>0&&(e.events&SCE_NET_EPOLLIN))return true;
        if(r>0&&(e.events&(SCE_NET_EPOLLERR|SCE_NET_EPOLLHUP)))throw std::runtime_error("Socket disconnected");
        return false;
    }
    void write(const Bytes& b) override{
        size_t p=0;auto deadline=sceKernelGetProcessTimeWide()+10000000;
        while(p<b.size()){wait(SCE_NET_EPOLLOUT,deadline);int n=sceNetSend(fd,b.data()+p,b.size()-p,0);if(retry(n))continue;if(n<=0)fail("Send",n);p+=n;}
    }
    Bytes read(size_t size) override{
        Bytes b(size);size_t p=0;auto deadline=sceKernelGetProcessTimeWide()+5000000;
        while(p<size){wait(SCE_NET_EPOLLIN,deadline);int n=sceNetRecv(fd,b.data()+p,size-p,0);if(retry(n))continue;if(n<=0)fail("Receive",n);p+=n;}return b;
    }
};
// Browse over both standard multicast and legacy unicast response paths.
// Nonblocking UDP keeps the UI responsive throughout the scan.
class Browser {
    int legacy=-1,multicast=-1;
    mdns::Cache cache;
    uint64_t started=0,next_query=0;
    unsigned packets=0;
    static SceNetSockaddrIn address(const char* ip,uint16_t port){
        SceNetSockaddrIn a{};a.sin_len=sizeof(a);a.sin_family=SCE_NET_AF_INET;a.sin_port=sceNetHtons(port);
        if(ip)sceNetInetPton(SCE_NET_AF_INET,ip,&a.sin_addr);
        return a;
    }
    static int make_socket(bool group){
        int s=sceNetSocket("atv-mdns",SCE_NET_AF_INET,SCE_NET_SOCK_DGRAM,0);if(s<0)return s;
        int one=1;
        if(sceNetSetsockopt(s,SCE_NET_SOL_SOCKET,SCE_NET_SO_NBIO,&one,sizeof(one))<0){sceNetSocketClose(s);return -1;}
        if(group){
            sceNetSetsockopt(s,SCE_NET_SOL_SOCKET,SCE_NET_SO_REUSEADDR,&one,sizeof(one));
            sceNetSetsockopt(s,SCE_NET_SOL_SOCKET,SCE_NET_SO_REUSEPORT,&one,sizeof(one));
        }
        auto a=address(nullptr,group?5353:0);
        if(sceNetBind(s,reinterpret_cast<SceNetSockaddr*>(&a),sizeof(a))<0){sceNetSocketClose(s);return -1;}
        unsigned char ttl=255;
        sceNetSetsockopt(s,SCE_NET_IPPROTO_IP,SCE_NET_IP_MULTICAST_TTL,&ttl,sizeof(ttl));
        if(group){
            SceNetIpMreq membership{};membership.imr_multiaddr=address("224.0.0.251",5353).sin_addr;
            if(sceNetSetsockopt(s,SCE_NET_IPPROTO_IP,SCE_NET_IP_ADD_MEMBERSHIP,&membership,sizeof(membership))<0){sceNetSocketClose(s);return -1;}
        }
        return s;
    }
    void transmit(int s,const Bytes& b){
        if(s<0)return;auto dst=address("224.0.0.251",5353);
        sceNetSendto(s,b.data(),b.size(),0,reinterpret_cast<SceNetSockaddr*>(&dst),sizeof(dst));
    }
    void drain(int s){
        if(s<0)return;
        uint8_t bytes[9000];
        for(int i=0;i<32;++i){
            SceNetSockaddrIn from{};unsigned len=sizeof(from);
            int n=sceNetRecvfrom(s,bytes,sizeof(bytes),0,reinterpret_cast<SceNetSockaddr*>(&from),&len);
            if(n<=0)break;
            if(sceNetNtohs(from.sin_port)==5353){++packets;cache.ingest(Bytes(bytes,bytes+n));}
        }
    }
public:
    Browser(){
        legacy=make_socket(false);multicast=make_socket(true);
        if(legacy<0&&multicast<0)throw std::runtime_error("Cannot open mDNS sockets; check Wi-Fi");
        started=sceKernelGetProcessTimeWide();
    }
    ~Browser(){if(legacy>=0)sceNetSocketClose(legacy);if(multicast>=0)sceNetSocketClose(multicast);}
    Browser(const Browser&)=delete;
    Browser& operator=(const Browser&)=delete;
    bool tick(){
        auto now=sceKernelGetProcessTimeWide();
        drain(legacy);drain(multicast);
        if(now-started>=6500000)return false;
        if(now>=next_query){
            auto qs=cache.questions();
            // Individual questions also work with legacy mDNS responders.
            for(size_t i=0;i<std::min<size_t>(qs.size(),64);++i){
                transmit(legacy,mdns::query({qs[i]}));
                transmit(multicast,mdns::query({qs[i]},true));
            }
            next_query=now+1000000;
        }
        return true;
    }
    std::vector<Device> devices()const{return cache.devices();}
    unsigned received()const{return packets;}
};
Device load_endpoint(){
    auto b=read_artwork_file(endpoint_path,1024);std::istringstream f(std::string(b.begin(),b.end()));Device e;unsigned port=0;
    if(!(f>>e.ip>>port)||port==0||port>65535)throw std::runtime_error("Set endpoint.txt to Apple TV IP and Companion port");
    e.port=uint16_t(port);e.name=e.ip;return e;
}
bool saved(const std::string& path){return native_exists(path);}
std::string profile_path(const std::string& key){
    return std::string(directory)+"/profiles/"+hex(sha512(ascii(key)))+".credentials";
}
constexpr const char* migrated_path="ux0:data/apple-tv-remote/legacy-migrated";
constexpr const char* last_tv_path="ux0:data/apple-tv-remote/last-tv.txt";
std::string last_tv_key(){
    for(const auto& path:{std::string(last_tv_path),std::string(last_tv_path)+".bak"}){
        auto b=read_artwork_file(path,512);std::istringstream f(std::string(b.begin(),b.end()));std::string key;
        if(std::getline(f,key)&&!key.empty()&&key.size()<=256)return key;
    }
    return {};
}
void remember_tv(const Device& d){if(!native_replace(last_tv_path,ascii(d.profile_key()+"\n")))session_log("Cannot save last TV");}
std::string favorites_path(const Device& d){return std::string(directory)+"/profiles/"+hex(sha512(ascii(d.profile_key())))+".favorites";}
std::set<std::string> load_favorites(const Device& d){
    auto path=favorites_path(d);
    if(!saved(path))path+=".bak";
    auto b=read_artwork_file(path,65536);std::istringstream f(std::string(b.begin(),b.end()));std::set<std::string> out;std::string s;
    while(out.size()<256&&std::getline(f,s))if(!s.empty()&&s.size()<=256)out.insert(s);
    return out;
}
void save_favorites(const Device& d,const std::set<std::string>& values){
    std::string data;for(auto& v:values)data+=v+"\n";
    if(!native_replace(favorites_path(d),ascii(data)))throw std::runtime_error("Cannot save favorites");
}
Credentials load_credentials(const std::string& path);
std::string existing_profile(const Device& d,bool legacy=true){
    for(auto& key:{d.profile_key(),d.fallback_key()}){
        auto path=profile_path(key);
        for(const auto& candidate:{path,path+".bak"}){
            if(!saved(candidate))continue;
            try{load_credentials(candidate);return candidate;}
            catch(const std::exception&){session_log("Invalid pairing file; checking backup");}
        }
    }
    if(legacy&&saved(creds_path)&&!saved(migrated_path))return creds_path;
    return {};
}
Credentials load_credentials(const std::string& path){
    auto b=read_artwork_file(path,4096);if(b.empty())throw std::runtime_error("No valid saved pairing");return Credentials::deserialize(b);
}
void save_credentials(const std::string& path,const Credentials& c){
    bool invalid=false;
    if(saved(path)){try{load_credentials(path);}catch(const std::exception&){invalid=true;}}
    if(!native_replace(path,c.serialize(),invalid))throw std::runtime_error("Credential save failed");
}
enum class Screen { Idle,Busy,Pin,Connected };
struct SessionView {Screen screen=Screen::Idle;std::string status;unsigned revision=0;std::vector<LaunchableApp> apps;bool apps_loaded=false;MediaCapabilities media;std::optional<Device> endpoint;};
enum class TouchPhase { Down=1, Move=3, Up=4 };
class RemoteWorker {
    struct Lock{
        pthread_mutex_t& mutex;
        explicit Lock(pthread_mutex_t& m):mutex(m){pthread_mutex_lock(&mutex);}
        ~Lock(){pthread_mutex_unlock(&mutex);}
    };
    enum class Kind { Connect,Finish,Press,ListApps,Launch,Touch,Text,MediaSubscribe,MediaCommand };
    struct Job {
        Kind kind;
        unsigned token;
        Device device;
        bool force_pair=false;
        std::string pin;
        Button button=Button::Up;
        int x=0,y=0;
        TouchPhase phase=TouchPhase::Down;
        uint64_t touch_time=0;
        std::u16string text;
        uint64_t press_deadline=0;
        bool quiet=false;
    };
    pthread_t thread{};
    pthread_mutex_t mutex{};
    std::atomic<unsigned> generation{1};
    std::atomic<bool> stopping{false};
    std::deque<Job> jobs;
    SessionView view;
    bool in_flight=false;
    std::unique_ptr<VitaSocket> socket;
    std::unique_ptr<Client> client;
    Device active;
    unsigned session_token=0;
    uint64_t last=0;
    bool connected=false;
    bool media_subscribed=false;
    bool touch_active=false;
    Device rediscover(unsigned id,const Device& original){
        if(original.instance.empty()&&original.identifier.empty())return original;
        Browser search;
        while(search.tick()){check(id);sceKernelDelayThread(50000);}
        check(id);
        for(const auto& candidate:search.devices()){
            const bool match=!original.identifier.empty()?candidate.identifier==original.identifier:
                candidate.fallback_key()==original.fallback_key();
            if(match){session_log("Rediscovered saved TV at "+candidate.ip+":"+std::to_string(candidate.port));return candidate;}
        }
        return original;
    }
    void close(){client.reset();socket.reset();connected=false;session_token=0;media_subscribed=false;touch_active=false;}
    void check(unsigned id){if(generation.load()!=id||stopping.load())throw std::runtime_error("Cancelled");}
    void publish(unsigned id,Screen screen,const std::string& status){
        if(screen!=Screen::Connected||status!="Command sent")session_log(status);
        Lock lock(mutex);
        if(generation.load()!=id)return;
        if(view.screen==screen&&view.status==status)return;
        view.screen=screen;view.status=status;if(screen!=Screen::Connected)view.media={};++view.revision;
    }
    void open_socket(unsigned id){
        close();check(id);session_token=id;
        session_log("Opening Companion TCP socket");
        socket=std::make_unique<VitaSocket>(active.ip,active.port,generation,id);
        client=std::make_unique<Client>(*socket);
        client->diagnostic=session_log;
        client->unsolicited=[this,id](const Value& event){
            auto media=parse_media_capabilities(event);
            if(!media.known)return;
            Lock lock(mutex);if(generation.load()==id){view.media=media;++view.revision;}
        };
        session_log("Companion TCP connected");
    }
    void authenticated(unsigned id,const Credentials& c){
        open_socket(id);publish(id,Screen::Busy,"Authenticating...");
        client->authenticate(c);check(id);publish(id,Screen::Busy,"Starting remote session...");
        try{client->start_remote(c);}
        catch(const std::exception& e){
            check(id);
            if(std::string(e.what()).find("TVRCSessionStart:")!=0)throw;
            // Never continue on a potentially desynchronized transport.
            session_log("Optional TVRC registration failed; retrying base session on new socket");
            open_socket(id);client->authenticate(c);check(id);
            client->start_remote(c,"Vita Remote",false);
        }
        check(id);connected=true;last=sceKernelGetProcessTimeWide();
    }
    void request_pairing(unsigned id){
        open_socket(id);publish(id,Screen::Busy,"Requesting pairing PIN...");
        client->begin_pairing();check(id);publish(id,Screen::Pin,"Enter the PIN displayed on the TV");
    }
    void run_job(const Job& job){
        unsigned id=job.token;check(id);
        if(job.kind==Kind::Connect){
            close();active=job.device;
            if(diagnostics_enabled)write_artwork_file(session_path,nullptr,0);
            session_log(ATV_VERSION ": model="+active.model+" flags="+active.flags+" Companion version="+active.version);
            session_log("Endpoint "+active.ip+":"+std::to_string(active.port));
            session_log(job.force_pair?"Forced new pairing":"Connect or pair");
            auto path=job.force_pair?std::string():existing_profile(active);
            if(path.empty()){
                request_pairing(id);
            }else{
                auto c=load_credentials(path);
                session_log(path==creds_path?"Trying legacy credentials":"Trying device profile");
                try{authenticated(id,c);}
                catch(const DeviceIdentityMismatch&){
                    check(id);
                    session_log("Saved pairing belongs to a different identity; opening a fresh PIN pairing. Original credentials retained.");
                    request_pairing(id);
                    return;
                }catch(...){
                    if(path==creds_path&&generation.load()==id)session_log("Legacy profile failed; use Triangle to pair explicitly");
                    throw;
                }
                auto target=profile_path(active.profile_key());
                if(path!=target){
                    check(id);save_credentials(target,c);
                    if(path==creds_path)write_artwork_log(migrated_path,"Migrated",false);
                }
                remember_tv(active);publish(id,Screen::Connected,"Remote ready");
            }
        }else if(job.kind==Kind::Finish){
            if(!client||session_token!=id)throw std::runtime_error("Pairing session expired");
            auto c=client->finish_pairing(job.pin);check(id);
            session_log("PIN pairing completed; saving profile");
            authenticated(id,c);check(id);
            save_credentials(profile_path(active.profile_key()),c);
            remember_tv(active);publish(id,Screen::Connected,"Paired and connected");
        }else if(job.kind==Kind::ListApps||job.kind==Kind::Launch){
            if(!connected||!client||session_token!=id)return;
            try{
                if(job.kind==Kind::ListApps){
                    auto apps=client->list_apps();check(id);
                    Lock lock(mutex);if(generation.load()==id){
                        view.apps=std::move(apps);view.apps_loaded=true;
                        if(!job.quiet)view.status=view.apps.empty()?"No launchable apps reported":"Choose an app to open";
                        ++view.revision;
                    }
                }else{
                    client->launch_app(job.pin);check(id);
                    publish(id,Screen::Connected,"App launch requested");
                }
                last=sceKernelGetProcessTimeWide();
            }catch(const RequestRejected& e){
                check(id);
                Lock lock(mutex);if(generation.load()==id){
                    if(job.kind==Kind::ListApps)view.apps_loaded=true;
                    if(!job.quiet)view.status=e.what();
                    ++view.revision;
                }
            }
        }else if(job.kind==Kind::MediaSubscribe||job.kind==Kind::MediaCommand){
            if(!connected||!client||session_token!=id)return;
            try{
                if(job.kind==Kind::MediaSubscribe){
                    if(!media_subscribed){client->subscribe_media();media_subscribed=true;}
                }else{
                    client->media_command(unsigned(job.x));check(id);
                    publish(id,Screen::Connected,"Playback command sent");
                }
                last=sceKernelGetProcessTimeWide();
            }catch(const RequestRejected& e){check(id);publish(id,Screen::Connected,e.what());}
        }else if(job.kind==Kind::Text){
            if(!connected||!client||session_token!=id)return;
            try{
                bool sent=client->type_text(job.text);check(id);
                publish(id,Screen::Connected,sent?"Text sent":"Select a text field on your TV first");
            }catch(const RequestRejected& e){check(id);publish(id,Screen::Connected,e.what());}
        }else if(job.kind==Kind::Touch){
            if(!connected||!client||session_token!=id)return;
            if(job.phase!=TouchPhase::Down&&!touch_active)return;
            client->touch(job.x,job.y,int(job.phase),job.touch_time);
            touch_active=job.phase!=TouchPhase::Up;
            last=sceKernelGetProcessTimeWide();
        }else if(job.kind==Kind::Press){
            if(!connected||!client||session_token!=id||sceKernelGetProcessTimeWide()>=job.press_deadline)return;
            try{
                client->press(job.button);check(id);last=sceKernelGetProcessTimeWide();
                publish(id,Screen::Connected,"Command sent");
            }catch(const RequestRejected& e){check(id);publish(id,Screen::Connected,e.what());}
        }
    }
    void run(){
        while(!stopping.load()){
            if(session_token&&session_token!=generation.load())close();
            Job job{Kind::Press,0,{},false,{},Button::Up};
            {Lock lock(mutex);if(!jobs.empty()){job=std::move(jobs.front());jobs.pop_front();in_flight=true;}}
            unsigned id=job.token?job.token:session_token;
            try{
                if(job.token)run_job(job);
                else if(connected&&socket->readable()){check(id);client->poll_event();}
                else if(connected&&sceKernelGetProcessTimeWide()-last>5000000){check(id);client->heartbeat();last=sceKernelGetProcessTimeWide();}
                else sceKernelDelayThread(connected?4000:10000);
            }catch(const std::exception& e){
                if(generation.load()==id)session_log(std::string("ERROR: ")+e.what());
                bool retry=connected&&generation.load()==id&&!stopping.load();
                close();
                if(retry){
                    {Lock lock(mutex);if(generation.load()==id)jobs.clear();}
                    // Never replay commands or start PIN pairing after a dropped connection.
                    for(unsigned attempt=0;attempt<3&&generation.load()==id&&!stopping.load();++attempt){
                        try{
                            publish(id,Screen::Busy,"Reconnecting ("+std::to_string(attempt+1)+"/3)...");
                            for(unsigned n=0;n<10*(attempt+1);++n){check(id);sceKernelDelayThread(100000);}
                            auto path=existing_profile(active,false);if(path.empty())break;
                            auto credentials=load_credentials(path);
                            const auto previous=active;
                            if(attempt>0){
                                try{active=rediscover(id,previous);}
                                catch(const std::exception&){check(id);active=previous;}
                            }
                            try{authenticated(id,credentials);}
                            catch(...){active=previous;throw;}
                            {Lock lock(mutex);if(generation.load()==id){view.endpoint=active;++view.revision;}}
                            publish(id,Screen::Connected,"Reconnected");break;
                        }catch(const DeviceIdentityMismatch&){close();break;}
                        catch(const std::exception& error){session_log(error.what());close();}
                    }
                    if(connected){Lock lock(mutex);in_flight=false;continue;}
                }
                Lock lock(mutex);
                if(generation.load()==id){jobs.clear();view.screen=Screen::Idle;view.status=e.what();++view.revision;}
            }
            if(job.token){Lock lock(mutex);in_flight=false;}
        }
        close();
    }
    static void* entry(void* self){static_cast<RemoteWorker*>(self)->run();return nullptr;}
public:
    RemoteWorker(){
        if(pthread_mutex_init(&mutex,nullptr)!=0)throw std::runtime_error("Cannot initialize remote mutex");
        pthread_attr_t attr;
        if(pthread_attr_init(&attr)!=0){pthread_mutex_destroy(&mutex);throw std::runtime_error("Cannot initialize remote thread attributes");}
        int r=pthread_attr_setstacksize(&attr,256*1024);
        if(!r)r=pthread_create(&thread,&attr,entry,this);
        pthread_attr_destroy(&attr);
        if(r){pthread_mutex_destroy(&mutex);throw std::runtime_error("Cannot start remote network worker");}
    }
    ~RemoteWorker(){
        stopping.store(true);generation.fetch_add(1);pthread_join(thread,nullptr);pthread_mutex_destroy(&mutex);
    }
    SessionView snapshot(){Lock lock(mutex);return view;}
    void begin(const Device& device,bool pair){
        Lock lock(mutex);unsigned id=generation.fetch_add(1)+1;jobs.clear();
        jobs.push_back({Kind::Connect,id,device,pair,{},Button::Up});
        view.apps.clear();view.apps_loaded=false;view.media={};view.endpoint.reset();
        view.screen=Screen::Busy;view.status="Connecting to "+device.name+"...";++view.revision;
    }
    void finish(const std::string& pin){
        Lock lock(mutex);if(view.screen!=Screen::Pin)return;
        jobs.push_back({Kind::Finish,generation.load(),{},false,pin,Button::Up});
        view.screen=Screen::Busy;view.status="Verifying PIN...";++view.revision;
    }
    void press(Button button,bool repeat=false){
        Lock lock(mutex);if(view.screen!=Screen::Connected||jobs.size()>=3||(repeat&&(in_flight||!jobs.empty())))return;
        Job job{Kind::Press,generation.load(),{},false,{},button};
        job.press_deadline=sceKernelGetProcessTimeWide()+(repeat?100000:250000);
        // Interactive presses take precedence over queued background discovery.
        auto background=std::find_if(jobs.begin(),jobs.end(),[](const Job& j){return j.kind==Kind::ListApps&&j.quiet;});
        jobs.insert(background,std::move(job));
    }
    void list_apps(bool quiet=false){
        Lock lock(mutex);if(view.screen!=Screen::Connected)return;
        if(std::any_of(jobs.begin(),jobs.end(),[](const Job& j){return j.kind==Kind::ListApps;}))return;
        Job job{Kind::ListApps,generation.load(),{},false,{},Button::Up};job.quiet=quiet;
        jobs.push_back(std::move(job));
        view.apps_loaded=false;if(!quiet)view.status="Loading apps...";++view.revision;
    }
    void launch(const std::string& bundle){
        Lock lock(mutex);if(view.screen!=Screen::Connected||jobs.size()>=3)return;
        jobs.push_back({Kind::Launch,generation.load(),{},false,bundle,Button::Up});
        view.status="Opening app...";++view.revision;
    }
    bool touch(int x,int y,TouchPhase phase,uint64_t time){
        Lock lock(mutex);
        if(view.screen!=Screen::Connected||(phase==TouchPhase::Down&&jobs.size()>=3))return false;
        if(phase==TouchPhase::Move&&!jobs.empty()){
            auto& tail=jobs.back();
            if(tail.kind==Kind::Touch&&tail.phase==TouchPhase::Move){
                tail.x=x;tail.y=y;tail.touch_time=time;
                return true;
            }
        }
        Job job{Kind::Touch,generation.load(),{},false,{},Button::Up};
        job.x=x;job.y=y;job.phase=phase;job.touch_time=time;
        jobs.push_back(std::move(job));
        return true;
    }
    void media(bool subscribe,unsigned command=0){
        Lock lock(mutex);if(view.screen!=Screen::Connected||jobs.size()>=3)return;
        Job j{subscribe?Kind::MediaSubscribe:Kind::MediaCommand,generation.load(),{},false,{},Button::Up};j.x=int(command);jobs.push_back(std::move(j));
    }
    void send_text(std::u16string text){
        Lock lock(mutex);if(view.screen!=Screen::Connected||text.empty()||jobs.size()>=3)return;
        Job j{Kind::Text,generation.load(),{},false,{},Button::Up};j.text=std::move(text);jobs.push_back(std::move(j));
    }
    void cancel(){
        Lock lock(mutex);generation.fetch_add(1);jobs.clear();view.apps.clear();view.apps_loaded=false;view.media={};view.endpoint.reset();view.screen=Screen::Idle;view.status="Disconnected";++view.revision;
    }
};
enum class MediaPhase { Closed, PairingNeeded, Connecting, Pin, VerifyingPin, PinFailed, Live, Error };
struct NowPlayingView {
    MediaPhase phase=MediaPhase::Closed;
    unsigned revision=0;
    std::string message;
    std::optional<MediaSnapshot> playing;
    std::shared_ptr<const ArtworkImage> art;
};
class NowPlayingWorker {
    enum class Action { Open, Pair, Finish };
    struct Job {Action action;unsigned token;Device device;std::string pin;};
    struct Lock {
        pthread_mutex_t& mutex;
        explicit Lock(pthread_mutex_t& m):mutex(m){pthread_mutex_lock(&mutex);}
        ~Lock(){pthread_mutex_unlock(&mutex);}
    };
    pthread_t thread{};
    pthread_mutex_t mutex{};
    std::atomic<unsigned> generation{1};
    std::atomic<bool> stopping{false};
    std::optional<Job> pending;
    NowPlayingView view;
    std::unique_ptr<AirPlayMedia> session;
    Device active;
    unsigned token=0;
    bool live=false,pin_accepted=false;
    Bytes encoded_art;
    std::shared_ptr<const ArtworkImage> art;

    void clear_view(MediaPhase phase,const std::string& message={}){
        const auto version=view.revision+1;
        view={phase,version,message,{},{}};
    }
    void publish(unsigned id,MediaPhase phase,const std::string& message={}){
        Lock lock(mutex);if(id==generation.load())clear_view(phase,message);
    }
    void close(){
        session.reset();live=false;pin_accepted=false;token=0;
        encoded_art=Bytes{};art.reset();
    }
    static std::string media_profile(const std::string& key){return profile_path(key)+".airplay";}
    void start_stream(const Credentials& credentials){
        if(token!=generation.load())return;
        session->start(credentials);
        live=true;
        media_log("Media tunnel opened");
        publish(token,MediaPhase::Live);
    }
    bool try_saved(const std::string& path,const char* source){
        if(path.empty()||token!=generation.load())return false;
        media_log(source);
        const auto credentials=load_credentials(path);
        try{
            session->authenticate(credentials);
        }catch(const AirPlayPairingRequired& error){
            media_log(error.what());return false;
        }
        start_stream(credentials);
        return true;
    }
    void command(const Job& job){
        if(job.token!=generation.load())return;
        if(job.action==Action::Finish){
            if(!session||token!=job.token)return;
            const auto credentials=session->finish_pairing(job.pin);
            if(token!=generation.load())return;
            pin_accepted=true;
            save_credentials(media_profile(active.profile_key()),credentials);
            media_log("AirPlay pairing saved");
            publish(token,MediaPhase::Connecting,"AirPlay paired. Opening Now Playing…");
            if(token!=generation.load())return;
            session->authenticate(credentials);
            start_stream(credentials);
            return;
        }
        close();active=job.device;token=job.token;
        media_log(job.action==Action::Pair?"Requesting an AirPlay PIN":"Opening Now Playing",true);
        session=std::make_unique<AirPlayMedia>(active.airplay_port?active.airplay_port:7000,
            [this,id=token](uint16_t port){return std::make_unique<VitaSocket>(active.ip,port,generation,id);},
            []{return sceKernelGetProcessTimeWide();},[this,id=token]{
                if(id!=generation.load())throw std::runtime_error("Cancelled");
                sceKernelDelayThread(5000);
            },[](const std::string& stage){media_log(stage);});
        if(job.action==Action::Pair){
            session->begin_pairing();
            publish(token,MediaPhase::Pin);
            return;
        }
        for(const auto& key:{active.profile_key(),active.fallback_key()}){
            const auto base=media_profile(key);
            std::string path;
            for(const auto& candidate:{base,base+".bak"}){
                if(!saved(candidate))continue;
                try{load_credentials(candidate);path=candidate;break;}
                catch(const std::exception&){media_log("Invalid AirPlay pairing file; checking backup");}
            }
            if(path.empty())continue;
            if(try_saved(path,"Trying saved AirPlay pairing"))return;
            break;
        }
        if(try_saved(existing_profile(active,false),"Trying saved remote pairing on AirPlay"))return;
        media_log("AirPlay requires a separate pairing");
        publish(token,MediaPhase::PairingNeeded);
        close();
    }
    void publish_playing(){
        const auto state=session->current();
        // Log state transitions without recording the user's viewing titles.
        if(state){
            bool changed=false;
            {Lock lock(mutex);changed=!view.playing||view.playing->bundle!=state->bundle||
                view.playing->item!=state->item||view.playing->title!=state->title||
                view.playing->state!=state->state;}
            if(changed)media_log("Now Playing changed: client="+state->bundle+" state="+std::to_string(int(state->state)));
        }else{
            bool had=false;{Lock lock(mutex);had=bool(view.playing);}
            if(had)media_log("Now Playing cleared");
        }
        const Bytes empty;
        const auto& incoming=state?state->artwork:empty;
        if(incoming!=encoded_art){
            encoded_art=incoming;art.reset();
            ArtworkImage decoded;
            if(!encoded_art.empty()&&decode_media_artwork(encoded_art,decoded))
                art=std::make_shared<ArtworkImage>(std::move(decoded));
        }
        std::optional<MediaSnapshot> text;
        if(state){text=*state;text->artwork=Bytes{};}
        Lock lock(mutex);
        if(token==generation.load()){
            view.playing=std::move(text);view.art=art;++view.revision;
        }
    }
    void run(){
        while(!stopping.load()){
            if(token&&token!=generation.load())close();
            std::optional<Job> job;
            {Lock lock(mutex);job=std::move(pending);pending.reset();}
            const unsigned id=job?job->token:token;
            try{
                if(job)command(*job);
                else if(live&&session->poll())publish_playing();
            }catch(const std::exception& e){
                if(id==generation.load()){
                    media_log(e.what());
                    if(job&&job->action==Action::Finish&&!pin_accepted)
                        publish(id,MediaPhase::PinFailed,"AirPlay couldn't confirm the code.");
                    else if(job&&job->action==Action::Finish)
                        publish(id,MediaPhase::Error,"Code accepted. "+std::string(e.what()));
                    else
                        publish(id,job&&job->action==Action::Pair?MediaPhase::PairingNeeded:MediaPhase::Error,e.what());
                }
                close();
            }
            sceKernelDelayThread(live?10000:20000);
        }
        close();
    }
    static void* entry(void* self){static_cast<NowPlayingWorker*>(self)->run();return nullptr;}
public:
    NowPlayingWorker(){
        if(pthread_mutex_init(&mutex,nullptr)!=0)throw std::runtime_error("Cannot initialize Now Playing");
        pthread_attr_t attr;
        if(pthread_attr_init(&attr)!=0){pthread_mutex_destroy(&mutex);throw std::runtime_error("Cannot initialize Now Playing thread");}
        int r=pthread_attr_setstacksize(&attr,256*1024);
        if(!r)r=pthread_create(&thread,&attr,entry,this);
        pthread_attr_destroy(&attr);
        if(r){pthread_mutex_destroy(&mutex);throw std::runtime_error("Cannot start Now Playing worker");}
    }
    ~NowPlayingWorker(){
        stopping.store(true);generation.fetch_add(1);pthread_join(thread,nullptr);pthread_mutex_destroy(&mutex);
    }
    void open(const Device& device,bool pair=false){
        Lock lock(mutex);
        pending=Job{pair?Action::Pair:Action::Open,generation.fetch_add(1)+1,device,{}};
        clear_view(MediaPhase::Connecting,pair?"Requesting an AirPlay PIN…":"Connecting to AirPlay…");
    }
    void finish(const std::string& pin){
        Lock lock(mutex);
        if(view.phase!=MediaPhase::Pin)return;
        pending=Job{Action::Finish,generation.load(),{},pin};
        clear_view(MediaPhase::VerifyingPin);
    }
    void stop(bool pairing_cancelled=false){
        Lock lock(mutex);
        generation.fetch_add(1);pending.reset();
        clear_view(pairing_cancelled?MediaPhase::PairingNeeded:MediaPhase::Closed);
    }
    std::optional<NowPlayingView> update(unsigned revision){
        Lock lock(mutex);
        if(view.revision==revision)return {};
        return view;
    }
};
// Lightweight vector UI, rendered at the Vita's native 960 x 544.
constexpr uint32_t background=RGBA8(8,8,9,255), ink=RGBA8(246,246,248,255),
    secondary=RGBA8(165,165,170,255), surface=RGBA8(34,34,36,255),
    edge=RGBA8(51,51,54,255), raised_surface=RGBA8(58,58,61,255),
    track_surface=RGBA8(24,24,26,255), pad_surface=RGBA8(28,28,30,255);
enum class Page { Remote, Apps, Playing };
constexpr int screen_width=960, screen_height=544;
struct Rect {
    int x,y,w,h;
    constexpr int center_x()const{return x+w/2;}
    constexpr int center_y()const{return y+h/2;}
    bool contains(int px,int py,int radius=0)const{
        if(px<x||px>=x+w||py<y||py>=y+h)return false;
        if(radius==0)return true;
        const int dx=px-std::clamp(px,x+radius,x+w-radius);
        const int dy=py-std::clamp(py,y+radius,y+h-radius);
        return dx*dx+dy*dy<=radius*radius;
    }
};
constexpr Rect device_button{32,24,356,52}, page_tabs{616,24,312,52};
constexpr Rect setup_panel{328,32,600,436}, setup_action{32,402,236,48};
constexpr Rect scan_button{794,49,114,36}, previous_devices{808,414,44,34}, next_devices{864,414,44,34};
constexpr Rect pin_confirm{758,402,150,48};
constexpr size_t devices_per_page=4;
constexpr int device_row_radius=19;
constexpr Rect device_row(size_t slot){return {348,103+int(slot)*74,560,66};}
constexpr Rect pin_field(size_t digit){return {392+int(digit)*124,186,100,112};}
constexpr Rect refresh_button{598,105,116,34}, app_filter_button{726,105,202,34};
constexpr int app_columns=3, apps_per_grid=6;
constexpr const char* app_placeholder="placeholder";
constexpr Rect app_grid_area{0,147,screen_width,328};
constexpr Rect app_tile(size_t slot){
    return {116+int(slot%app_columns)*254,155+int(slot/app_columns)*148,artwork_tile_width,artwork_tile_height};
}
constexpr Rect touchpad{32,100,664,370}, volume_rocker{744,218,164,58};
constexpr int touchpad_radius=34, pad_arrow_x=174, pad_arrow_y=100;
bool in_circle(int x,int y,int cx,int cy,int radius){
    const int dx=x-cx,dy=y-cy;
    return dx*dx+dy*dy<=radius*radius;
}
int page_offset=0;
void ui_rect(float x,float y,float w,float h,uint32_t c){vita2d_draw_rectangle(x+page_offset,y,w,h,c);}
void ui_circle(float x,float y,float r,uint32_t c){vita2d_draw_fill_circle(x+page_offset,y,r,c);}
void ui_line(float x,float y,float x2,float y2,uint32_t c){vita2d_draw_line(x+page_offset,y,x2+page_offset,y2,c);}
void rounded(float x,float y,float w,float h,float r,uint32_t color){
    r=std::min(r,std::min(w,h)/2);
    ui_rect(x+r,y,w-2*r,h,color);
    ui_rect(x,y+r,r,h-2*r,color);
    ui_rect(x+w-r,y+r,r,h-2*r,color);
    ui_circle(x+r,y+r,r,color);
    ui_circle(x+w-r,y+r,r,color);
    ui_circle(x+r,y+h-r,r,color);
    ui_circle(x+w-r,y+h-r,r,color);
}
void stroke(float x,float y,float x2,float y2,float width,uint32_t color){
    const float length=std::hypot(x2-x,y2-y);
    const float nx=(y-y2)/length,ny=(x2-x)/length;
    const int lines=int(std::round(width));
    for(int i=0;i<lines;++i){
        const float offset=i-(lines-1)*.5f;
        ui_line(x+nx*offset,y+ny*offset,x2+nx*offset,y2+ny*offset,color);
    }
}
void arrow(float x,float y,int direction,uint32_t color,float size=1){
    float dx=0,dy=0;
    if(direction==0)dy=-1;else if(direction==1)dy=1;else if(direction==2)dx=-1;else dx=1;
    const float tip_x=x+dx*4*size,tip_y=y+dy*4*size;
    const float tail_x=x-dx*4*size,tail_y=y-dy*4*size;
    const float span=8*size,width=2.4f*size;
    stroke(tip_x,tip_y,tail_x+dy*span,tail_y-dx*span,width,color);
    stroke(tip_x,tip_y,tail_x-dy*span,tail_y+dx*span,width,color);
    ui_circle(tip_x,tip_y,width/2,color);
    ui_circle(tail_x+dy*span,tail_y-dx*span,width/2,color);
    ui_circle(tail_x-dy*span,tail_y+dx*span,width/2,color);
}
enum class Symbol { Back, Home, PlayPause, Plus, Minus, Keyboard, Power, Previous, Play, Pause, Next };
struct RoundControl {
    int x,y,radius;
    Symbol symbol;
    bool contains(int px,int py)const{return in_circle(px,py,x,y,radius);}
};
constexpr RoundControl keyboard_control{780,147,28,Symbol::Keyboard};
struct RemoteButton {RoundControl control; Button command;};
constexpr RemoteButton remote_buttons[]={
    {{872,147,28,Symbol::Power},Button::Sleep},
    {{748,406,26,Symbol::PlayPause},Button::PlayPause},
    {{826,406,37,Symbol::Back},Button::Back},
    {{904,406,26,Symbol::Home},Button::Home}
};
void play_triangle(int x,int y,int direction,uint32_t color){
    for(int row=-9;row<=9;++row){
        const int width=(10-std::abs(row))*14/10;
        const int left=direction>0?x-6:x+7-width;
        ui_rect(left,y+row,width,1,color);
    }
}
void remote_symbol(int x,int y,Symbol symbol,uint32_t color,uint32_t background){
    auto pause=[&](int cx){ui_rect(cx-5,y-9,3,18,color);ui_rect(cx+2,y-9,3,18,color);};
    switch(symbol){
    case Symbol::Back:
        arrow(x,y,2,color,1.55f);
        break;
    case Symbol::Home:
        rounded(x-14,y-12,28,20,4,color);
        rounded(x-12,y-10,24,16,2,background);
        rounded(x-6,y+11,12,2,1,color);
        break;
    case Symbol::PlayPause:
        play_triangle(x-7,y,1,color);
        pause(x+9);
        break;
    case Symbol::Plus:
        ui_rect(x-1.5f,y-10,3,20,color);
        [[fallthrough]];
    case Symbol::Minus:
        ui_rect(x-10,y-1.5f,20,3,color);
        break;
    case Symbol::Keyboard:
        rounded(x-15,y-10,30,20,4,color);
        rounded(x-13,y-8,26,16,2,background);
        for(int row=0;row<2;++row)
            for(int col=0;col<5;++col)ui_rect(x-10+col*4.5f,y-5+row*4,2,2,color);
        ui_rect(x-6,y+3,12,2,color);
        break;
    case Symbol::Power:
        ui_circle(x,y+1,9,color);
        ui_circle(x,y+1,6.5f,background);
        ui_rect(x-4,y-11,8,9,background);
        ui_rect(x-1,y-11,2,10,color);
        break;
    case Symbol::Previous:
        play_triangle(x+2,y,-1,color);
        ui_rect(x-10,y-9,3,18,color);
        break;
    case Symbol::Play:
        play_triangle(x,y,1,color);
        break;
    case Symbol::Pause:
        pause(x);
        break;
    case Symbol::Next:
        play_triangle(x-2,y,1,color);
        ui_rect(x+8,y-9,3,18,color);
        break;
    }
}
struct PlaybackControl {const char* label; Symbol symbol; unsigned command;};
constexpr PlaybackControl playback_controls[]={
    {"Previous",Symbol::Previous,4},{"Play",Symbol::Play,1},
    {"Pause",Symbol::Pause,2},{"Next",Symbol::Next,3}
};
constexpr Rect playback_button(int index){return {32+index*228,380,212,72};}
constexpr Rect now_playing_panel{32,100,896,262}, playing_art_bounds{54,122,218,218};
constexpr Rect media_setup_button{310,266,186,46};
std::string playback_time(double seconds){
    auto whole=unsigned(std::clamp(seconds,0.0,31536000.0));
    const auto minutes=(whole/60)%60,second=whole%60;
    std::string time=std::to_string(whole>=3600?minutes:whole/60)+":"+(second<10?"0":"")+std::to_string(second);
    if(whole>=3600)time=std::to_string(whole/3600)+":"+(minutes<10?"0":"")+time;
    return time;
}
vita2d_texture* upload_artwork(const ArtworkImage& image){
    if(!image.width||!image.height||image.width>512||image.height>512||
       image.rgba.size()!=size_t(image.width)*image.height*4)return nullptr;
    auto tex=vita2d_create_empty_texture_format(image.width,image.height,SCE_GXM_TEXTURE_FORMAT_U8U8U8U8_ABGR);
    if(!tex)return nullptr;
    auto data=static_cast<uint8_t*>(vita2d_texture_get_datap(tex));
    const auto stride=vita2d_texture_get_stride(tex);
    const auto row_bytes=image.width*4;
    if(!data||stride<row_bytes||sceGxmTextureValidate(&tex->gxm_tex)<0){
        vita2d_free_texture(tex);return nullptr;
    }
    for(unsigned y=0;y<image.height;++y)
        std::memcpy(data+size_t(y)*stride,image.rgba.data()+size_t(y)*row_bytes,row_bytes);
    vita2d_texture_set_filters(tex,SCE_GXM_TEXTURE_FILTER_LINEAR,SCE_GXM_TEXTURE_FILTER_LINEAR);
    return tex;
}

std::string fallback_artwork(const LaunchableApp& app){
    if(!is_apple_system_bundle(app.bundle))return app_brand_slug(app);
    std::string id=app.bundle;
    for(auto& c:id)if(c>='A'&&c<='Z')c=char(c+32);
    if(id=="com.apple.tv")return "system/tv";
    const std::pair<const char*,const char*> system_apps[]={
        {"watchlist","tv"},{"videos","tv"},{"sing","sing"},{"music","music"},{"podcast","podcasts"},
        {"appstore","appstore"},{"settings","settings"},{"preferences","settings"},{"photo","photos"},
        {"slideshow","photos"},{"search","search"},{"spotlight","search"},{"homesharing","computers"},
        {"computer","computers"},{"arcade","arcade"},{"game","arcade"},{"fitness","fitness"},
        {"workout","fitness"},{"facetime","facetime"}
    };
    for(const auto& item:system_apps)if(id.find(item.first)!=std::string::npos)return std::string("system/")+item.second;
    return "system/generic";
}
// Draw controller symbols directly, independent of system font glyph coverage.
void glyph(float x,float y,char kind,uint32_t color=ink){
    auto line=[&](float a,float b,float c,float d){for(int k=-1;k<=1;++k)ui_line(x+a,y+b+k,x+c,y+d+k,color);};
    if(kind=='X'){line(-7,-7,7,7);line(-7,7,7,-7);}
    else if(kind=='O'){ui_circle(x,y,9,color);ui_circle(x,y,6,surface);}
    else if(kind=='T'){line(0,-9,-9,7);line(-9,7,9,7);line(9,7,0,-9);}
    else if(kind=='S'){line(-8,-8,8,-8);line(8,-8,8,8);line(8,8,-8,8);line(-8,8,-8,-8);}
}
struct App {
    vita2d_pgf* font=nullptr;
    struct ButtonIcon {char key;const char* file;uint32_t color;vita2d_texture* texture=nullptr;};
    ButtonIcon button_icons[4]={
        {'X',"app0:assets/ui/cross.png",uint32_t(RGBA8(112,174,255,255))},
        {'O',"app0:assets/ui/circle.png",uint32_t(RGBA8(255,105,111,255))},
        {'S',"app0:assets/ui/square.png",uint32_t(RGBA8(246,148,205,255))},
        {'T',"app0:assets/ui/triangle.png",uint32_t(RGBA8(91,214,160,255))}
    };
    struct TextFace {int pixels;vita2d_font* handle=nullptr;};
    // libvita2d caches a glyph by index within each font, so each face must draw at one size.
    TextFace inter_sizes[7]={{16},{18},{21},{24},{28},{37},{52}};
    Screen screen=Screen::Idle;
    std::unique_ptr<RemoteWorker> worker;
    std::string status="Ready", discovery_status;
    std::string pin="0000";
    size_t digit=0;
    unsigned revision=0;
    std::unique_ptr<Browser> browser;
    std::vector<Device> devices;
    size_t selected=0;
    Device active;
    uint32_t repeating=0;
    uint64_t repeat_at=0;
    bool picker=false,apps_loaded=false,apps_requested=false;
    bool apps_prefetch_attempted=false;
    Page active_page=Page::Remote;
    MediaCapabilities media_info;
    std::unique_ptr<NowPlayingWorker> media_worker;
    NowPlayingView now_playing;
    std::shared_ptr<const ArtworkImage> uploaded_media_art;
    vita2d_texture* media_texture=nullptr;
    std::unique_ptr<ArtworkWorker> artwork;
    struct Icon {vita2d_texture* texture=nullptr;uint64_t used=0;};
    std::map<std::string,Icon> icons,fallback_icons;
    std::set<std::string> requested_artwork,refresh_artwork,retry_artwork;
    std::vector<std::string> artwork_priority;
    uint64_t transition_start=0;
    int transition_direction=1;
    Page transition_from=Page::Remote;
    std::vector<LaunchableApp> apps;
    size_t app_selected=0;
    std::set<std::string> favorites;
    std::vector<LaunchableApp> displayed_apps;
    bool favorites_only=false;
    std::string preferred_tv;
    bool keyboard=false,ime_module=false;
    SceWChar16 ime_text[513]{},ime_initial[1]{};
    void open_keyboard(){
        if(keyboard||screen!=Screen::Connected)return;
        if(!ime_module){if(sceSysmoduleLoadModule(SCE_SYSMODULE_IME)<0){status="Keyboard unavailable";return;}ime_module=true;}
        static const SceWChar16 title[]={ 'E','n','t','e','r',' ','t','e','x','t',' ','o','n',' ','A','p','p','l','e',' ','T','V',0 };
        std::fill(std::begin(ime_text),std::end(ime_text),0);
        SceImeDialogParam p{};sceImeDialogParamInit(&p);
        p.type=SCE_IME_TYPE_DEFAULT;p.option=SCE_IME_OPTION_NO_ASSISTANCE|SCE_IME_OPTION_NO_AUTO_CAPITALIZATION;
        p.dialogMode=SCE_IME_DIALOG_DIALOG_MODE_WITH_CANCEL;p.title=title;p.maxTextLength=512;
        p.initialText=ime_initial;p.inputTextBuffer=ime_text;
        if(sceImeDialogInit(&p)<0){status="Cannot open keyboard";return;}
        keyboard=true;repeating=0;touching=false;
    }
    void poll_keyboard(){
        if(!keyboard||sceImeDialogGetStatus()!=SCE_COMMON_DIALOG_STATUS_FINISHED)return;
        SceImeDialogResult r{};bool ok=sceImeDialogGetResult(&r)>=0&&r.button==SCE_IME_DIALOG_BUTTON_ENTER;
        sceImeDialogTerm();keyboard=false;
        if(ok&&screen==Screen::Connected&&!picker){
            std::u16string text;for(size_t i=0;i<512&&ime_text[i];++i)text.push_back(char16_t(ime_text[i]));
            worker->send_text(std::move(text));
        }
        std::fill(std::begin(ime_text),std::end(ime_text),0);
    }
    bool touching=false,touch_valid=false;
    int start_x=0,start_y=0,last_x=0,last_y=0;
    uint64_t touch_started_at=0;
    enum class TouchRoute { Standard, Pad, Apps };
    TouchRoute touch_route=TouchRoute::Standard;
    bool pad_dragged=false,pad_streaming=false;
    uint8_t touch_id=0;
    Screen touch_screen=Screen::Idle;
    bool touch_picker=false;
    Page touch_page=Page::Remote;
    int touch_min_x=0,touch_min_y=0,touch_max_x=1919,touch_max_y=1087;
    void reset(){
        if(worker)worker->cancel();
        if(media_worker)media_worker->stop();
        screen=Screen::Idle;picker=false;active_page=Page::Remote;transition_start=0;
    }
    void sync(){
        if(!worker)return;
        auto v=worker->snapshot();if(v.revision==revision)return;
        if(v.endpoint)active=*v.endpoint;
        if(v.screen==Screen::Pin&&screen!=Screen::Pin){pin="0000";digit=0;}
        if(v.screen!=screen){
            if(screen==Screen::Connected&&media_worker)media_worker->stop();
            repeating=0;picker=false;active_page=Page::Remote;transition_start=0;
            if(v.screen!=Screen::Connected){apps_requested=false;apps_prefetch_attempted=false;app_selected=0;}
            else{favorites=load_favorites(active);preferred_tv=active.profile_key();}
        }
        if(v.screen!=screen||v.screen==Screen::Idle)startup_log(v.status.c_str());
        revision=v.revision;screen=v.screen;status=v.status;
        apps=std::move(v.apps);apps_loaded=v.apps_loaded;media_info=v.media;
        if(screen==Screen::Connected&&apps_loaded&&!apps.empty()&&!saved(favorites_path(active))&&!saved(favorites_path(active)+".bak")){
            const char* defaults[]={"Netflix","YouTube","Disney+","Prime Video","Plex","Hulu","Max","Apple TV"};
            for(auto& a:apps)for(auto n:defaults)if(a.name==n)favorites.insert(a.bundle);
            save_favorites(active,favorites);
        }
        filter_apps();
    }
    void filter_apps(){
        displayed_apps.clear();
        for(auto& a:apps)if(!favorites_only||favorites.count(a.bundle))displayed_apps.push_back(a);
        app_selected=displayed_apps.empty()?0:std::min(app_selected,displayed_apps.size()-1);
    }
    void toggle_favorite(){
        if(app_selected>=displayed_apps.size())return;
        auto id=displayed_apps[app_selected].bundle;
        if(id.find_first_of("\r\n")!=std::string::npos)return;
        if(favorites.count(id)){favorites.erase(id);status="Removed from favorites";}
        else{favorites.insert(id);status="Added to favorites";}
        save_favorites(active,favorites);filter_apps();
    }
    void scan(){
        browser.reset();devices.clear();selected=0;
        browser=std::make_unique<Browser>();discovery_status="Searching nearby devices...";
    }
    void update_scan(){
        if(!browser)return;
        bool running=browser->tick();
        std::string old_ip,old_key;
        if(selected<devices.size()){old_ip=devices[selected].ip;old_key=devices[selected].profile_key();}
        devices=browser->devices();
        if(old_ip.empty()&&picker){old_ip=active.ip;old_key=active.profile_key();}
        auto it=std::find_if(devices.begin(),devices.end(),[&](const Device& d){return d.ip==old_ip||d.profile_key()==old_key;});
        selected=it!=devices.end()?size_t(it-devices.begin()):std::min(selected,devices.empty()?size_t(0):devices.size()-1);
        if(!running){
            auto received=browser->received();browser.reset();
            if(!picker&&!preferred_tv.empty()){
                auto preferred=std::find_if(devices.begin(),devices.end(),[&](const Device& d){return d.profile_key()==preferred_tv||d.fallback_key()==preferred_tv;});
                if(preferred!=devices.end())selected=size_t(preferred-devices.begin());
            }
            discovery_status=devices.empty()?"Discovery replies: "+std::to_string(received):"";
        }
    }
    size_t first_device()const{return selected/devices_per_page*devices_per_page;}
    void step_devices(int direction){
        const size_t first=first_device();
        if(direction<0&&first>0)selected=first-devices_per_page;
        if(direction>0&&first+devices_per_page<devices.size())selected=first+devices_per_page;
    }
    bool same_tv(const Device& d)const{return d.ip==active.ip||d.profile_key()==active.profile_key();}
    void open_picker(){picker=true;repeating=0;scan();}
    void close_picker(){picker=false;browser.reset();status="Remote ready";}
    void set_page(Page page){
        if(page==active_page)return;
        if(active_page==Page::Playing&&media_worker)media_worker->stop();
        transition_direction=page>active_page?1:-1;transition_from=active_page;
        transition_start=sceKernelGetProcessTimeWide();
        active_page=page;repeating=0;
        if(page==Page::Apps){
            for(const auto& bundle:retry_artwork)requested_artwork.erase(bundle);
            retry_artwork.clear();
            if(!apps_requested){apps_requested=true;worker->list_apps();}
        }
        if(page==Page::Playing){
            worker->media(true);
            if(media_worker)media_worker->open(active);
        }
    }
    void connect(bool pair){
        if(media_worker)media_worker->stop();
        picker=false;active_page=Page::Remote;transition_start=0;apps_requested=false;apps_prefetch_attempted=false;app_selected=0;browser.reset();
        worker->begin(active,pair);sync();
    }
    void connect_manual(){active=load_endpoint();connect(false);}
    void choose(bool pair){
        if(devices.empty()){status="No device selected";return;}
        if(browser&&devices[selected].identifier.empty()){discovery_status="Resolving device identity...";return;}
        if(picker&&!pair&&same_tv(devices[selected])){
            if(devices[selected].airplay_port)active.airplay_port=devices[selected].airplay_port;
            close_picker();return;
        }
        active=devices[selected];connect(pair);
    }
    void launch_selected(){if(app_selected<displayed_apps.size())worker->launch(displayed_apps[app_selected].bundle);}
    void step_app_grid(int direction){
        const size_t first=app_selected/apps_per_grid*apps_per_grid;
        if(direction<0&&first>0)app_selected-=apps_per_grid;
        if(direction>0&&first+apps_per_grid<displayed_apps.size())
            app_selected=std::min(app_selected+apps_per_grid,displayed_apps.size()-1);
    }
    bool load_fonts(){
        bool loaded=false;
        const auto texture_memory=vita2d_texture_get_alloc_memblock_type();
        // Keep the fixed-size glyph atlases in GPU-mapped main memory.
        vita2d_texture_set_alloc_memblock_type(SCE_KERNEL_MEMBLOCK_TYPE_USER_RW_UNCACHE);
        for(auto& face:inter_sizes){
            const char* path=face.pixels<=18?"app0:assets/fonts/Inter-Medium.ttf":
                                             "app0:assets/fonts/Inter-Regular.ttf";
            face.handle=vita2d_load_font_file(path);
            loaded=loaded||face.handle;
        }
        font=vita2d_load_default_pgf();
        vita2d_texture_set_alloc_memblock_type(texture_memory);
        if(!loaded&&font)startup_log("Inter unavailable; using system font");
        return loaded||font;
    }
    void free_fonts(){
        for(auto& face:inter_sizes)if(face.handle)vita2d_free_font(face.handle);
        if(font)vita2d_free_pgf(font);
    }
    void load_button_icons(){
        const auto memory=vita2d_texture_get_alloc_memblock_type();
        vita2d_texture_set_alloc_memblock_type(SCE_KERNEL_MEMBLOCK_TYPE_USER_RW_UNCACHE);
        for(auto& icon:button_icons){
            try{
                auto bytes=read_artwork_file(icon.file,16384);
                ArtworkImage image;
                if(decode_media_artwork(bytes,image)&&image.width==64&&image.height==64)
                    icon.texture=upload_artwork(image);
            }catch(const std::exception& e){startup_log(e.what());}
            if(!icon.texture)startup_log("Controller icon unavailable; using vector fallback");
        }
        vita2d_texture_set_alloc_memblock_type(memory);
    }
    void free_button_icons(){
        for(auto& icon:button_icons){
            if(icon.texture)vita2d_free_texture(icon.texture);
            icon.texture=nullptr;
        }
    }
    void button_glyph(float x,float y,char key,float size=25){
        for(const auto& icon:button_icons){
            if(icon.key!=key)continue;
            if(icon.texture){
                const float scale=size/64.0f;
                vita2d_draw_texture_scale(icon.texture,x+page_offset-size/2,y-size/2,scale,scale);
            }else glyph(x,y,key,icon.color);
            return;
        }
        glyph(x,y,key,secondary);
    }
    const TextFace* text_face(const std::string& s,float scale)const{
        // Keep the system font available for names in scripts outside Inter's coverage.
        if(font&&std::any_of(s.begin(),s.end(),[](unsigned char c){return c>=0xd5&&c!=0xe1&&c!=0xe2;}))
            return nullptr;
        const int target=int(std::round(21*scale));
        const TextFace* closest=nullptr;
        for(const auto& face:inter_sizes){
            if(face.handle&&(!closest||std::abs(face.pixels-target)<=std::abs(closest->pixels-target)))
                closest=&face;
        }
        return closest;
    }
    int text_width(const std::string& s,float scale,const TextFace* face)const{
        return face?vita2d_font_text_width(face->handle,face->pixels,s.c_str()):
                    vita2d_pgf_text_width(font,scale,s.c_str());
    }
    std::string fit(std::string s,float scale,int width,const TextFace* face)const{
        if(text_width(s,scale,face)<=width)return s;
        while(!s.empty()&&text_width(s+"...",scale,face)>width){
            size_t i=s.size()-1;while(i>0&&(static_cast<unsigned char>(s[i])&0xc0)==0x80)--i;s.resize(i);
        }return s+"...";
    }
    void text(int x,int y,float scale,uint32_t color,const std::string& s,const TextFace* face){
        if(face)vita2d_font_draw_text(face->handle,x+page_offset,y,color,face->pixels,s.c_str());
        else vita2d_pgf_draw_text(font,x+page_offset,y,color,scale,s.c_str());
    }
    void label(int x,int y,float scale,uint32_t color,const std::string& s,int width=850){
        const auto face=text_face(s,scale);
        text(x,y,scale,color,fit(s,scale,width,face),face);
    }
    void center(int x,int y,float scale,uint32_t color,const std::string& s,int width=850){
        const auto face=text_face(s,scale);
        auto t=fit(s,scale,width,face);
        text(x-text_width(t,scale,face)/2,y,scale,color,t,face);
    }
    void hint(int x,int y,char symbol,const char* text){button_glyph(x,y-5,symbol);label(x+17,y,.72f,ink,text,200);}
    void draw_app_focus(const Rect& bounds){
        constexpr int inset=artwork_tile_radius;
        ui_rect(bounds.x+inset,bounds.y-5,bounds.w-2*inset,2,ink);
        ui_rect(bounds.x+inset,bounds.y+bounds.h+3,bounds.w-2*inset,2,ink);
        ui_rect(bounds.x-5,bounds.y+inset,2,bounds.h-2*inset,ink);
        ui_rect(bounds.x+bounds.w+3,bounds.y+inset,2,bounds.h-2*inset,ink);
    }
    void draw_app_initial(const LaunchableApp& app,const Rect& bounds){
        auto tile=fallback_icons.find(app_placeholder);
        if(tile!=fallback_icons.end()&&tile->second.texture){
            tile->second.used=sceKernelGetProcessTimeWide();
            vita2d_draw_texture(tile->second.texture,bounds.x+page_offset,bounds.y);
        }else{
            rounded(bounds.x,bounds.y,bounds.w,bounds.h,artwork_tile_radius,surface);
        }
        const auto start=app.name.find_first_not_of(" \t\r\n");
        std::string initial="?";
        if(start!=std::string::npos){
            auto end=start+1;
            while(end<app.name.size()&&(static_cast<unsigned char>(app.name[end])&0xc0)==0x80)++end;
            initial=app.name.substr(start,end-start);
            if(initial[0]>='a'&&initial[0]<='z')initial[0]=char(initial[0]-('a'-'A'));
        }
        constexpr float scale=2.5f;
        const auto face=text_face(initial,scale);
        const auto x=bounds.center_x()-text_width(initial,scale,face)/2;
        const auto baseline=bounds.center_y()+19;
        text(x,baseline+2,scale,RGBA8(11,14,29,145),initial,face);
        text(x,baseline,scale,ink,initial,face);
    }
    void draw_app_tile(const LaunchableApp& app,const Rect& bounds,bool focused){
        auto it=icons.find(app.bundle);
        if(it!=icons.end()&&it->second.texture){
            it->second.used=sceKernelGetProcessTimeWide();
            vita2d_draw_texture(it->second.texture,bounds.x+page_offset,bounds.y);
        }else{
            auto local=fallback_icons.find(fallback_artwork(app));
            auto texture=local==fallback_icons.end()?nullptr:local->second.texture;
            if(texture)local->second.used=sceKernelGetProcessTimeWide();
            if(texture&&vita2d_texture_get_width(texture)==artwork_tile_width){
                vita2d_draw_texture(texture,bounds.x+page_offset,bounds.y);
            }else if(texture){
                rounded(bounds.x,bounds.y,bounds.w,bounds.h,artwork_tile_radius,surface);
                constexpr int mark_size=96;
                const float scale=float(mark_size)/vita2d_texture_get_width(texture);
                vita2d_draw_texture_scale(texture,bounds.center_x()+page_offset-mark_size/2,bounds.center_y()-mark_size/2,scale,scale);
            }else{
                draw_app_initial(app,bounds);
            }
        }
        if(focused)draw_app_focus(bounds);
    }
    std::string evict_icon(std::map<std::string,Icon>& cache,const std::set<std::string>& keep){
        auto oldest=cache.end();
        for(auto it=cache.begin();it!=cache.end();++it)
            if(!keep.count(it->first)&&(oldest==cache.end()||it->second.used<oldest->second.used))oldest=it;
        if(oldest==cache.end())return {};
        auto key=oldest->first;
        if(oldest->second.texture){
            vita2d_wait_rendering_done();
            vita2d_free_texture(oldest->second.texture);
        }
        cache.erase(oldest);
        return key;
    }
    void update_artwork(){
        if(transition_start)return;
        const bool warm=screen==Screen::Connected&&!picker&&!keyboard&&active_page!=Page::Playing;
        // Warm the Apps tab before its first visit, but don't repeatedly retry a failed
        // background list request on automatic reconnection.
        if(warm&&!apps_prefetch_attempted){
            apps_prefetch_attempted=true;
            if(!apps_requested&&!apps_loaded){apps_requested=true;worker->list_apps(true);}
        }
        const auto window=artwork_window(warm?displayed_apps.size():0,app_selected,apps_per_grid);
        std::vector<std::string> priority;
        std::set<std::string> keep,keep_fallback;
        keep_fallback.insert(app_placeholder);
        for(size_t i=window.first;i<window.end;++i){
            const auto& app=displayed_apps[i];
            if(keep.insert(app.bundle).second)priority.push_back(app.bundle);
            auto key=fallback_artwork(app);if(!key.empty())keep_fallback.insert(key);
        }
        if(priority!=artwork_priority){
            if(artwork)for(const auto& bundle:artwork->prioritize(priority))requested_artwork.erase(bundle);
            artwork_priority=priority;
        }
        constexpr size_t downloaded_limit=apps_per_grid*2,fallback_limit=apps_per_grid*2+1;
        bool attempted_upload=false;
        ArtworkWorker::Result result;
        // Keep each frame to one texture upload, outside the drawing pass.
        if(artwork&&artwork->take(result)){
            if(result.retry)retry_artwork.insert(result.bundle);
            else if(result.final)retry_artwork.erase(result.bundle);
            const auto& image=result.image;
            constexpr size_t row_bytes=artwork_tile_width*4;
            if(!keep.count(result.bundle)){
                // Disk cache was already populated by the worker. Don't displace the
                // visible/lookahead tiles with results from an abandoned page.
                requested_artwork.erase(result.bundle);
            }else if(image.width==artwork_tile_width&&image.height==artwork_tile_height&&
               image.rgba.size()==row_bytes*artwork_tile_height){
                auto old=icons.find(result.bundle);
                if(old==icons.end()&&icons.size()>=downloaded_limit)requested_artwork.erase(evict_icon(icons,keep));
                attempted_upload=true;
                auto tex=upload_artwork(image);
                if(tex){
                    if(old!=icons.end()&&old->second.texture){
                        vita2d_wait_rendering_done();
                        vita2d_free_texture(old->second.texture);
                    }
                    icons[result.bundle]={tex,sceKernelGetProcessTimeWide()};
                }else{
                    retry_artwork.insert(result.bundle);
                    startup_log("Launcher texture upload failed");
                }
            }
            if(result.final)refresh_artwork.erase(result.bundle);
        }
        for(size_t i=window.first;i<window.end;++i){
            const auto& app=displayed_apps[i];
            if(!attempted_upload&&!icons.count(app.bundle)){
                auto key=fallback_artwork(app);
                const auto local=fallback_icons.find(key);
                if(key.empty()||(local!=fallback_icons.end()&&!local->second.texture))key=app_placeholder;
                if(!fallback_icons.count(key)){
                    if(fallback_icons.size()>=fallback_limit)evict_icon(fallback_icons,keep_fallback);
                    attempted_upload=true;
                    auto path="app0:assets/apps/"+key+".png";
                    auto png=read_artwork_file(path);
                    auto texture=png.empty()?nullptr:vita2d_load_PNG_buffer(png.data());
                    if(texture&&sceGxmTextureValidate(&texture->gxm_tex)<0){
                        vita2d_free_texture(texture);
                        texture=nullptr;
                    }
                    if(texture)vita2d_texture_set_filters(texture,SCE_GXM_TEXTURE_FILTER_LINEAR,SCE_GXM_TEXTURE_FILTER_LINEAR);
                    fallback_icons.emplace(std::move(key),Icon{texture,sceKernelGetProcessTimeWide()});
                }
            }
            if(artwork&&!requested_artwork.count(app.bundle)&&artwork->request(app.bundle,refresh_artwork.count(app.bundle)))
                requested_artwork.insert(app.bundle);
        }
    }
    void reload_artwork(){
        for(auto& a:displayed_apps){requested_artwork.erase(a.bundle);refresh_artwork.insert(a.bundle);}
    }
    void cleanup_artwork(){
        artwork.reset();vita2d_wait_rendering_done();
        for(auto& kv:icons)if(kv.second.texture)vita2d_free_texture(kv.second.texture);
        for(auto& kv:fallback_icons)if(kv.second.texture)vita2d_free_texture(kv.second.texture);
        icons.clear();fallback_icons.clear();
    }
    bool media_pin()const{
        const auto phase=now_playing.phase;
        return screen==Screen::Connected&&!picker&&active_page==Page::Playing&&
            (phase==MediaPhase::Pin||phase==MediaPhase::VerifyingPin||phase==MediaPhase::PinFailed);
    }
    bool media_setup_available()const{
        return media_worker&&(now_playing.phase==MediaPhase::PairingNeeded||now_playing.phase==MediaPhase::Error);
    }
    void start_media_setup(){
        if(media_setup_available())media_worker->open(active,now_playing.phase==MediaPhase::PairingNeeded);
    }
    void free_media_texture(){
        if(media_texture){
            vita2d_wait_rendering_done();
            vita2d_free_texture(media_texture);
            media_texture=nullptr;
        }
        uploaded_media_art.reset();
    }
    void update_now_playing(){
        if(!media_worker)return;
        if(auto v=media_worker->update(now_playing.revision)){
            const bool was_pin=media_pin();
            const auto previous_phase=now_playing.phase;
            now_playing=std::move(*v);
            if((was_pin||media_pin())&&previous_phase!=now_playing.phase)touch_valid=false;
            if(media_pin()&&now_playing.phase==MediaPhase::Pin&&previous_phase!=MediaPhase::Pin){pin="0000";digit=0;}
        }
        if(transition_start||now_playing.art==uploaded_media_art)return;
        free_media_texture();
        if(now_playing.art&&screen==Screen::Connected&&active_page==Page::Playing){
            uploaded_media_art=now_playing.art;
            media_texture=upload_artwork(*uploaded_media_art);
        }
    }
    bool media_enabled(unsigned command)const{return !media_info.known||(media_info.flags&(uint64_t(1)<<(command-1)));}
    void media_action(unsigned command){if(media_enabled(command))worker->media(false,command);}
    void draw_header(){
        const auto& device=device_button;
        rounded(device.x,device.y,device.w,device.h,device.h/2,edge);
        rounded(device.x+1,device.y+1,device.w-2,device.h-2,device.h/2-1,surface);
        remote_symbol(device.x+28,device.center_y(),Symbol::Home,ink,surface);
        label(device.x+55,device.center_y()+7,1.02f,ink,active.name,device.w-98);
        arrow(device.x+device.w-26,device.center_y(),1,secondary,.85f);

        const int tab_width=page_tabs.w/3;
        rounded(page_tabs.x,page_tabs.y,page_tabs.w,page_tabs.h,page_tabs.h/2,track_surface);
        rounded(page_tabs.x+int(active_page)*tab_width+4,page_tabs.y+4,tab_width-8,page_tabs.h-8,page_tabs.h/2-4,raised_surface);
        const char* titles[]={"Remote","Apps","Playing"};
        for(int i=0;i<3;++i){
            center(page_tabs.x+i*tab_width+tab_width/2,page_tabs.center_y()+6,.82f,
                   int(active_page)==i?ink:secondary,titles[i],tab_width-12);
        }
    }
    void draw_remote_button(const RoundControl& control){
        ui_circle(control.x,control.y,control.radius,edge);
        ui_circle(control.x,control.y,control.radius-1,surface);
        remote_symbol(control.x,control.y,control.symbol,ink,surface);
    }
    void draw_remote(){
        const int cx=touchpad.center_x(),cy=touchpad.center_y();
        rounded(touchpad.x,touchpad.y,touchpad.w,touchpad.h,touchpad_radius,pad_surface);
        ui_circle(cx,cy,24,secondary);
        ui_circle(cx,cy,20.5f,pad_surface);
        constexpr float chevron_size=1.8f;
        arrow(cx,cy-pad_arrow_y,0,secondary,chevron_size);
        arrow(cx,cy+pad_arrow_y,1,secondary,chevron_size);
        arrow(cx-pad_arrow_x,cy,2,secondary,chevron_size);
        arrow(cx+pad_arrow_x,cy,3,secondary,chevron_size);

        draw_remote_button(keyboard_control);
        for(const auto& button:remote_buttons)draw_remote_button(button.control);

        const auto& rocker=volume_rocker;
        rounded(rocker.x,rocker.y,rocker.w,rocker.h,rocker.h/2,edge);
        rounded(rocker.x+1,rocker.y+1,rocker.w-2,rocker.h-2,rocker.h/2-1,surface);
        ui_rect(rocker.center_x(),rocker.center_y()-13,1,26,edge);
        remote_symbol(rocker.x+rocker.w/4,rocker.center_y(),Symbol::Minus,ink,surface);
        remote_symbol(rocker.center_x()+rocker.w/4,rocker.center_y(),Symbol::Plus,ink,surface);
        center(rocker.center_x(),rocker.y+rocker.h+25,.72f,secondary,"Volume");
    }
    void pill(const Rect& bounds,const char* title){
        rounded(bounds.x,bounds.y,bounds.w,bounds.h,bounds.h/2,surface);
        center(bounds.x+bounds.w/2,bounds.y+23,.74f,ink,title,bounds.w-16);
    }
    void draw_apps(){
        label(32,129,.95f,ink,favorites_only?"Favorites":"All apps");
        pill(refresh_button,"Refresh");
        pill(app_filter_button,favorites_only?"Show all apps":"Show favorites");
        if(displayed_apps.empty()){
            center(480,262,1.03f,ink,!apps_loaded?"Loading apps...":favorites_only?"No favorites yet":"No launchable apps reported");
            if(apps_loaded&&favorites_only)
                center(480,294,.78f,secondary,"Show all apps and press Triangle to pin an app");
            return;
        }

        size_t first=app_selected/apps_per_grid*apps_per_grid;
        for(size_t i=first;i<displayed_apps.size()&&i<first+apps_per_grid;++i)
            draw_app_tile(displayed_apps[i],app_tile(i-first),i==app_selected);
        const auto& focused=displayed_apps[app_selected];
        if(!icons.count(focused.bundle))label(app_tile(0).x,459,.73f,secondary,focused.name,550);
        if(displayed_apps.size()>apps_per_grid){
            auto pages=std::to_string(first/apps_per_grid+1)+" / "+std::to_string((displayed_apps.size()+apps_per_grid-1)/apps_per_grid);
            const auto last=app_tile(app_columns-1);
            label(last.x+last.w-text_width(pages,.73f,text_face(pages,.73f)),459,.73f,secondary,pages);
        }
    }
    void draw_playing(){
        const auto& panel=now_playing_panel;
        const auto& box=playing_art_bounds;
        rounded(panel.x,panel.y,panel.w,panel.h,30,track_surface);
        rounded(box.x,box.y,box.w,box.h,20,surface);
        if(media_texture&&now_playing.art==uploaded_media_art){
            const float width=vita2d_texture_get_width(media_texture),height=vita2d_texture_get_height(media_texture);
            const float scale=std::min(box.w/width,box.h/height);
            vita2d_draw_texture_scale(media_texture,box.center_x()+page_offset-width*scale/2,
                                      box.center_y()-height*scale/2,scale,scale);
        }else{
            remote_symbol(box.center_x(),box.center_y(),Symbol::Home,secondary,surface);
        }
        constexpr int x=310,width=580;
        if(now_playing.playing){
            const auto& item=*now_playing.playing;
            const char* state="";
            switch(item.state){
            case PlaybackState::Unknown: break;
            case PlaybackState::Playing: state="Playing";break;
            case PlaybackState::Paused: state="Paused";break;
            case PlaybackState::Stopped: state="Stopped";break;
            case PlaybackState::Interrupted: state="Interrupted";break;
            case PlaybackState::Seeking: state="Seeking";break;
            }
            const auto source=item.app.empty()?item.bundle:item.app;
            const auto header=source.empty()?std::string(state):*state?source+"  •  "+state:source;
            label(x,155,.86f,secondary,header.empty()?"Now Playing":header,width);
            label(x,204,1.55f,ink,item.title.empty()?"Playback":item.title,width);
            auto detail=item.artist;
            if(!item.album.empty())detail+=detail.empty()?item.album:"  •  "+item.album;
            if(!detail.empty())label(x,242,.96f,secondary,detail,width);
            if(auto elapsed=media_position(item,sceKernelGetProcessTimeWide())){
                label(x,326,.75f,secondary,playback_time(*elapsed),140);
                if(item.duration){
                    constexpr int track_width=580;
                    rounded(x,292,track_width,4,2,edge);
                    const float played=float(track_width*std::clamp(*elapsed / *item.duration,0.0,1.0));
                    if(played>=1)rounded(x,292,played,4,2,ink);
                    auto total=playback_time(*item.duration);
                    label(x+track_width-text_width(total,.75f,text_face(total,.75f)),326,.75f,secondary,total,140);
                }
            }
        }else{
            const bool pair=now_playing.phase==MediaPhase::PairingNeeded;
            const char* title=pair?"Enable Now Playing":now_playing.phase==MediaPhase::Error?"Now Playing unavailable":
                now_playing.phase==MediaPhase::Live?"Waiting for playback info":"Now Playing";
            auto subtitle=now_playing.message;
            if(subtitle.empty()){
                if(pair)subtitle="Your TV requires a separate code for Now Playing.";
                else if(!media_worker)subtitle="Media connection unavailable.";
                else if(now_playing.phase==MediaPhase::Live)subtitle="Start playback on your Apple TV.";
                else subtitle="Connecting to AirPlay…";
            }
            label(x,193,1.45f,ink,title,width);
            label(x,230,.85f,secondary,subtitle,width);
            if(media_setup_available())setup_button(media_setup_button,'T',pair?"Pair AirPlay":"Retry");
        }
        for(int i=0;i<4;++i){
            const auto bounds=playback_button(i);
            const auto& control=playback_controls[i];
            const auto color=media_enabled(control.command)?ink:secondary;
            rounded(bounds.x,bounds.y,bounds.w,bounds.h,20,surface);
            remote_symbol(bounds.center_x(),bounds.y+25,control.symbol,color,surface);
            center(bounds.center_x(),bounds.y+55,.76f,color,control.label,bounds.w-12);
        }
    }
    void draw_page(Page page){
        switch(page){
        case Page::Remote: draw_remote();break;
        case Page::Apps: draw_apps();break;
        case Page::Playing: draw_playing();break;
        }
    }
    void draw_footer(){
        if(status!="Remote ready"&&status!="Command sent"&&status!="Choose an app to open")
            center(480,489,.72f,secondary,status,896);
        if(active_page!=Page::Remote)ui_rect(32,503,896,1,edge);
        if(active_page==Page::Playing){
            hint(64,522,'S',"Play / pause");
            hint(304,522,'O',"Remote");
            label(544,522,.73f,secondary,"Left / right  •  Previous / next",350);
        }else if(active_page==Page::Apps){
            hint(64,522,'X',"Open");
            if(!displayed_apps.empty())
                hint(200,522,'T',favorites.count(displayed_apps[app_selected].bundle)?"Unpin":"Pin");
            hint(336,522,'S',favorites_only?"All apps":"Favorites");
            hint(530,522,'O',"Remote");
            if(displayed_apps.size()>apps_per_grid)label(697,522,.73f,secondary,"Swipe grid or L / R",220);
        }else{
            center(480,522,.73f,secondary,"Swipe beside the pad or press Select to change pages  •  Start to switch TVs");
        }
    }
    void setup_button(const Rect& bounds,char key,const char* title){
        rounded(bounds.x,bounds.y,bounds.w,bounds.h,bounds.h/2,edge);
        rounded(bounds.x+1,bounds.y+1,bounds.w-2,bounds.h-2,bounds.h/2-1,surface);
        if(key=='L')center(bounds.x+21,bounds.center_y()+5,.75f,secondary,"L");
        else button_glyph(bounds.x+21,bounds.center_y(),key,28);
        label(bounds.x+40,bounds.center_y()+6,.8f,ink,title,bounds.w-52);
    }
    void draw_setup_intro(const char* title,const std::string& caption){
        ui_circle(62,62,30,edge);
        ui_circle(62,62,29,surface);
        remote_symbol(62,62,Symbol::Home,ink,surface);
        label(32,151,1.75f,ink,title,276);
        label(32,187,.86f,secondary,caption,274);
        rounded(setup_panel.x,setup_panel.y,setup_panel.w,setup_panel.h,30,track_surface);
    }
    void draw_activity(int x,int y){
        const int phase=int(sceKernelGetProcessTimeWide()/170000)%3;
        for(int i=0;i<3;++i){
            const int shade=i==phase?204:96;
            ui_circle(x+(i-1)*14,y,3,RGBA8(shade,shade,shade+2,255));
        }
    }
    void draw_device_row(const Device& device,const Rect& bounds,bool focused){
        if(focused)rounded(bounds.x,bounds.y,bounds.w,bounds.h,device_row_radius,raised_surface);
        const int cx=bounds.x+31,cy=bounds.center_y();
        ui_circle(cx,cy,21,focused?track_surface:surface);
        remote_symbol(cx,cy,Symbol::Home,focused?ink:secondary,focused?track_surface:surface);
        label(bounds.x+66,bounds.y+28,.98f,ink,device.name,335);
        label(bounds.x+66,bounds.y+50,.68f,secondary,device.ip,335);
        if(picker&&same_tv(device)){
            const Rect badge{bounds.x+bounds.w-125,cy-14,109,28};
            rounded(badge.x,badge.y,badge.w,badge.h,badge.h/2,focused?track_surface:surface);
            center(badge.center_x(),cy+5,.68f,ink,"Connected",97);
        }else if(browser&&device.identifier.empty()){
            label(bounds.x+bounds.w-105,cy+5,.68f,secondary,"Resolving",90);
        }else{
            arrow(bounds.x+bounds.w-27,cy,3,focused?ink:secondary);
        }
    }
    void draw_selector(){
        draw_setup_intro(picker?"Switch TVs":"Apple TV",picker?"Connected to "+active.name:"Choose a TV on your Wi-Fi.");
        setup_button(setup_action,picker?'O':'L',picker?"Back to remote":"Manual connection");
        label(352,74,1.13f,ink,"Nearby Apple TVs");
        setup_button(scan_button,'S',"Scan");
        ui_rect(352,94,552,1,edge);
        if(devices.empty()){
            const int cx=setup_panel.center_x();
            ui_circle(cx,207,32,surface);
            remote_symbol(cx,207,Symbol::Home,secondary,surface);
            center(cx,272,1.1f,ink,browser?"Looking for Apple TVs":"No Apple TVs found");
            if(browser)draw_activity(cx,308);
            else center(cx,308,.8f,secondary,"Wake your Apple TV and check Wi-Fi.");
        }else{
            const size_t first=first_device(),end=std::min(first+devices_per_page,devices.size());
            for(size_t i=first;i<end;++i){
                const auto bounds=device_row(i-first);
                draw_device_row(devices[i],bounds,i==selected);
                if(i+1<end)ui_rect(bounds.x+66,bounds.y+bounds.h+3,bounds.w-82,1,edge);
            }
            if(devices.size()>devices_per_page){
                auto range=std::to_string(end);
                if(end>first+1)range=std::to_string(first+1)+"–"+range;
                range+=" of "+std::to_string(devices.size());
                label(688,436,.72f,secondary,range,114);
                rounded(previous_devices.x,previous_devices.y,previous_devices.w,previous_devices.h,17,surface);
                rounded(next_devices.x,next_devices.y,next_devices.w,next_devices.h,17,surface);
                arrow(previous_devices.center_x(),previous_devices.center_y(),2,first>0?ink:edge);
                arrow(next_devices.center_x(),next_devices.center_y(),3,end<devices.size()?ink:edge);
            }
            hint(353,522,'X',picker&&same_tv(devices[selected])?"Keep this TV":"Connect");
            hint(504,522,'T',"Force pairing");
            label(730,522,.72f,secondary,"Up / down to move",174);
        }
        if((browser&&!devices.empty())||(!browser&&devices.empty()))
            label(352,436,.72f,secondary,discovery_status,328);
        if(screen==Screen::Idle&&status!="Ready")center(628,491,.72f,secondary,status,592);
    }
    void draw_pairing(bool airplay){
        const bool verifying=airplay&&now_playing.phase==MediaPhase::VerifyingPin;
        const bool failed=airplay&&now_playing.phase==MediaPhase::PinFailed;
        draw_setup_intro(airplay?"Pair AirPlay":"Pair Apple TV",active.name);
        setup_button(setup_action,'O',"Cancel");
        label(352,75,1.13f,ink,airplay?"AirPlay code":"Pairing code");
        const auto instruction=verifying?"Checking the code…":failed?now_playing.message:"Enter the four-digit code shown on your TV.";
        label(352,120,.86f,secondary,instruction,550);
        if(failed){setup_button(pin_confirm,'X',"Get new code");return;}
        for(size_t i=0;i<4;++i){
            const auto field=pin_field(i);
            const bool selected=i==digit&&!verifying;
            rounded(field.x,field.y,field.w,field.h,20,selected?secondary:edge);
            rounded(field.x+1,field.y+1,field.w-2,field.h-2,19,selected?raised_surface:surface);
            center(field.center_x(),field.center_y()+17,2.4f,verifying?secondary:ink,pin.substr(i,1));
        }
        if(verifying)return;
        center(setup_panel.center_x(),351,.78f,secondary,"Left / right to select  •  Up / down to change");
        setup_button(pin_confirm,'X',"Confirm");
    }
    void draw_setup(){
        if(screen==Screen::Idle||picker){draw_selector();return;}
        if(screen==Screen::Pin){draw_pairing(false);return;}
        draw_setup_intro("Apple TV",active.name);
        setup_button(setup_action,'O',"Cancel");
        const int cx=setup_panel.center_x();
        ui_circle(cx,207,32,surface);
        remote_symbol(cx,207,Symbol::Home,secondary,surface);
        center(cx,276,1.12f,ink,status,552);
        draw_activity(cx,313);
    }
    void draw(){
        // libvita2d reuses one temporary vertex pool on the next start_drawing().
        vita2d_wait_rendering_done();
        vita2d_start_drawing();vita2d_clear_screen();
        auto now=sceKernelGetProcessTimeWide();
        if(media_pin()){
            transition_start=0;draw_pairing(true);
        }else if(screen==Screen::Connected&&!picker){
            constexpr uint64_t duration=240000;
            if(transition_start&&!keyboard&&now-transition_start<duration){
                float t=float(now-transition_start)/duration;
                float eased=t*t*(3-2*t);
                page_offset=int(-transition_direction*screen_width*eased);
                draw_page(transition_from);
                page_offset+=transition_direction*screen_width;
            }else transition_start=0;
            draw_page(active_page);
            page_offset=0;
            draw_header();
            draw_footer();
        }else{
            transition_start=0;
            draw_setup();
        }
        vita2d_end_drawing();if(keyboard)vita2d_common_dialog_update();vita2d_swap_buffers();
    }
    void finish(){worker->finish(pin);sync();}
    void change_pin(uint32_t b){
        if(b&SCE_CTRL_LEFT)digit=(digit+3)%4;
        if(b&SCE_CTRL_RIGHT)digit=(digit+1)%4;
        if(b&SCE_CTRL_UP)pin[digit]=char('0'+(pin[digit]-'0'+1)%10);
        if(b&SCE_CTRL_DOWN)pin[digit]=char('0'+(pin[digit]-'0'+9)%10);
    }
    void cancel_pin(bool airplay){
        if(airplay)media_worker->stop(true);
        else{reset();sync();}
    }
    void confirm_pin(bool airplay){
        if(!airplay){finish();return;}
        if(now_playing.phase==MediaPhase::PinFailed)media_worker->open(active,true);
        else if(now_playing.phase==MediaPhase::Pin)media_worker->finish(pin);
    }
    void handle(uint32_t b,uint32_t held,bool sampled){
        sync();
        if(keyboard){poll_keyboard();return;}
        if(transition_start)return;
        if(media_pin()){
            if(now_playing.phase==MediaPhase::Pin)change_pin(b);
            if(b&SCE_CTRL_CIRCLE)cancel_pin(true);
            else if(b&SCE_CTRL_CROSS)confirm_pin(true);
            return;
        }
        if(screen==Screen::Idle||picker){
            update_scan();
            if(b&SCE_CTRL_SQUARE){scan();return;}
            if(picker&&(b&(SCE_CTRL_CIRCLE|SCE_CTRL_START))){close_picker();return;}
            if(!devices.empty()){
                if(b&SCE_CTRL_UP)selected=(selected+devices.size()-1)%devices.size();
                if(b&SCE_CTRL_DOWN)selected=(selected+1)%devices.size();
            }
            if(!picker&&(b&SCE_CTRL_LTRIGGER))connect_manual();
            else if(b&(SCE_CTRL_CROSS|SCE_CTRL_TRIANGLE))choose(bool(b&SCE_CTRL_TRIANGLE));
        }else if(screen==Screen::Busy){
            if(b&SCE_CTRL_CIRCLE){reset();sync();}
        }else if(screen==Screen::Pin){
            change_pin(b);
            if(b&SCE_CTRL_CIRCLE){reset();sync();}
            else if(b&SCE_CTRL_CROSS)finish();
        }else{
            if(b&SCE_CTRL_START){open_picker();return;}
            if(b&SCE_CTRL_SELECT){set_page(Page((int(active_page)+1)%3));return;}
            if(active_page==Page::Playing){
                if(b&SCE_CTRL_CIRCLE)set_page(Page::Remote);
                else if(b&SCE_CTRL_TRIANGLE)start_media_setup();
                else if(b&SCE_CTRL_LEFT)media_action(4);
                else if(b&SCE_CTRL_RIGHT)media_action(3);
                else if(b&(SCE_CTRL_SQUARE|SCE_CTRL_CROSS))worker->press(Button::PlayPause);
                return;
            }
            if(active_page==Page::Apps){
                if(b&SCE_CTRL_CIRCLE){set_page(Page::Remote);return;}
                if(b&SCE_CTRL_SQUARE){favorites_only=!favorites_only;app_selected=0;filter_apps();if(!apps_loaded||apps.empty())worker->list_apps();return;}
                if(b&SCE_CTRL_TRIANGLE){toggle_favorite();return;}
                if(displayed_apps.empty())return;
                if(b&SCE_CTRL_LEFT)app_selected=app_selected?app_selected-1:0;
                if(b&SCE_CTRL_RIGHT)app_selected=std::min(app_selected+1,displayed_apps.size()-1);
                if(b&SCE_CTRL_UP)app_selected=app_selected>=app_columns?app_selected-app_columns:app_selected;
                if(b&SCE_CTRL_DOWN)app_selected=std::min(app_selected+app_columns,displayed_apps.size()-1);
                if(b&SCE_CTRL_LTRIGGER)step_app_grid(-1);
                if(b&SCE_CTRL_RTRIGGER)step_app_grid(1);
                if(b&SCE_CTRL_CROSS)launch_selected();
                return;
            }
            if(!sampled)return;
            const std::pair<uint32_t,Button> keys[]={{SCE_CTRL_UP,Button::Up},{SCE_CTRL_DOWN,Button::Down},{SCE_CTRL_LEFT,Button::Left},{SCE_CTRL_RIGHT,Button::Right},{SCE_CTRL_CROSS,Button::Select},{SCE_CTRL_CIRCLE,Button::Back},{SCE_CTRL_TRIANGLE,Button::Home},{SCE_CTRL_SQUARE,Button::PlayPause},{SCE_CTRL_LTRIGGER,Button::VolumeDown},{SCE_CTRL_RTRIGGER,Button::VolumeUp}};
            constexpr uint32_t directions=SCE_CTRL_UP|SCE_CTRL_DOWN|SCE_CTRL_LEFT|SCE_CTRL_RIGHT;
            auto now=sceKernelGetProcessTimeWide();
            if(!(held&repeating))repeating=0;
            for(auto& k:keys)if(b&k.first){worker->press(k.second);repeating=(k.first&directions)?k.first:0;repeat_at=now+400000;break;}
            if(!b&&repeating&&now>=repeat_at){
                for(auto& k:keys)if(k.first==repeating){worker->press(k.second,true);break;}
                repeat_at=now+120000;
            }
        }
    }
    void tap(int x,int y){
        if(screen==Screen::Pin||media_pin()){
            const bool airplay=media_pin();
            if(setup_action.contains(x,y,setup_action.h/2)){cancel_pin(airplay);return;}
            if(airplay&&now_playing.phase==MediaPhase::VerifyingPin)return;
            if(pin_confirm.contains(x,y,pin_confirm.h/2)){confirm_pin(airplay);return;}
            if(airplay&&now_playing.phase==MediaPhase::PinFailed)return;
            for(size_t i=0;i<4;++i)if(pin_field(i).contains(x,y,20)){digit=i;break;}
            return;
        }
        if(screen==Screen::Idle||picker){
            if(scan_button.contains(x,y,scan_button.h/2)){scan();return;}
            if(setup_action.contains(x,y,setup_action.h/2)){
                if(picker)close_picker();
                else connect_manual();
                return;
            }
            if(devices.size()>devices_per_page){
                if(previous_devices.contains(x,y,17)){step_devices(-1);return;}
                if(next_devices.contains(x,y,17)){step_devices(1);return;}
            }
            const size_t first=first_device();
            for(size_t i=first;i<devices.size()&&i<first+devices_per_page;++i){
                if(device_row(i-first).contains(x,y,device_row_radius)){selected=i;choose(false);break;}
            }
            return;
        }
        if(screen==Screen::Busy){
            if(setup_action.contains(x,y,setup_action.h/2)){reset();sync();return;}
            return;
        }
        if(screen!=Screen::Connected)return;
        if(device_button.contains(x,y,device_button.h/2)){open_picker();return;}
        if(page_tabs.contains(x,y,page_tabs.h/2)){
            set_page(Page((x-page_tabs.x)/(page_tabs.w/3)));
            return;
        }
        if(active_page==Page::Playing){
            if(media_setup_button.contains(x,y,media_setup_button.h/2)&&media_setup_available()){
                start_media_setup();return;
            }
            for(int i=0;i<4;++i)
                if(playback_button(i).contains(x,y)){media_action(playback_controls[i].command);break;}
            return;
        }
        if(active_page==Page::Apps){
            if(refresh_button.contains(x,y)){reload_artwork();worker->list_apps();return;}
            if(app_filter_button.contains(x,y)){favorites_only=!favorites_only;app_selected=0;filter_apps();if(!apps_loaded||apps.empty())worker->list_apps();return;}
            const size_t first=app_selected/apps_per_grid*apps_per_grid;
            for(size_t i=first;i<displayed_apps.size()&&i<first+apps_per_grid;++i){
                if(app_tile(i-first).contains(x,y)){app_selected=i;launch_selected();break;}
            }
            return;
        }
        if(keyboard_control.contains(x,y)){open_keyboard();return;}
        for(const auto& button:remote_buttons){
            if(button.control.contains(x,y)){worker->press(button.command);return;}
        }
        if(volume_rocker.contains(x,y,volume_rocker.h/2)){
            worker->press(x<volume_rocker.center_x()?Button::VolumeDown:Button::VolumeUp);return;
        }
        if(touchpad.contains(x,y,touchpad_radius)){
            const int cx=touchpad.center_x(),cy=touchpad.center_y();
            constexpr int arrow_hit_radius=38;
            if(in_circle(x,y,cx-pad_arrow_x,cy,arrow_hit_radius))worker->press(Button::Left);
            else if(in_circle(x,y,cx+pad_arrow_x,cy,arrow_hit_radius))worker->press(Button::Right);
            else if(in_circle(x,y,cx,cy-pad_arrow_y,arrow_hit_radius))worker->press(Button::Up);
            else if(in_circle(x,y,cx,cy+pad_arrow_y,arrow_hit_radius))worker->press(Button::Down);
            else worker->press(Button::Select);
        }
    }
    bool pad_event(int x,int y,TouchPhase phase,uint64_t time){
        auto coord=[](int value,int origin,int extent){return std::clamp((value-origin)*1000/(extent-1),0,1000);};
        return worker->touch(coord(x,touchpad.x,touchpad.w),coord(y,touchpad.y,touchpad.h),phase,time);
    }
    void end_pad_touch(uint64_t now){
        if(pad_streaming)pad_event(last_x,last_y,TouchPhase::Up,now);
        pad_streaming=false;
    }
    void move_pad_touch(int x,int y,uint64_t now){
        const int dx=x-start_x,dy=y-start_y;
        if(!pad_dragged&&dx*dx+dy*dy<36)return;
        pad_dragged=true;
        if(!pad_streaming){
            pad_streaming=pad_event(start_x,start_y,TouchPhase::Down,touch_started_at);
            if(!pad_streaming)return;
            pad_event(x,y,TouchPhase::Move,now);
        }else if(x!=last_x||y!=last_y){
            pad_event(x,y,TouchPhase::Move,now);
        }
    }
    void touch(){
        SceTouchData data{};
        if(sceTouchPeek(SCE_TOUCH_PORT_FRONT,&data,1)<=0)return;
        const uint64_t now=sceKernelGetProcessTimeWide();
        if(keyboard||transition_start||data.reportNum>1){
            end_pad_touch(now);
            touching=data.reportNum!=0;touch_valid=false;return;
        }
        if(touching&&touch_valid&&(touch_screen!=screen||touch_picker!=picker||touch_page!=active_page)){
            end_pad_touch(now);
            touch_valid=false;
        }
        if(data.reportNum){
            auto& r=data.report[0];
            int x=std::clamp((int(r.x)-touch_min_x)*(screen_width-1)/std::max(1,touch_max_x-touch_min_x),0,screen_width-1);
            int y=std::clamp((int(r.y)-touch_min_y)*(screen_height-1)/std::max(1,touch_max_y-touch_min_y),0,screen_height-1);
            if(!touching){
                touching=true;touch_valid=true;touch_id=r.id;start_x=x;start_y=y;
                touch_screen=screen;touch_picker=picker;touch_page=active_page;
                touch_route=TouchRoute::Standard;
                touch_started_at=now;pad_dragged=false;
                if(screen==Screen::Connected&&!picker){
                    if(active_page==Page::Remote&&touchpad.contains(x,y,touchpad_radius))touch_route=TouchRoute::Pad;
                    if(active_page==Page::Apps&&app_grid_area.contains(x,y))touch_route=TouchRoute::Apps;
                }
            }
            if(touch_id!=r.id){
                end_pad_touch(now);touch_valid=false;
            }
            if(touch_valid&&touch_route==TouchRoute::Pad)move_pad_touch(x,y,now);
            last_x=x;last_y=y;return;
        }
        if(!touching)return;touching=false;
        end_pad_touch(now);
        if(!touch_valid)return;
        const int dx=last_x-start_x,dy=last_y-start_y;
        if(touch_route==TouchRoute::Pad){
            if(!pad_dragged)tap(start_x,start_y);
            return;
        }
        if(touch_route==TouchRoute::Apps){
            if(std::abs(dx)>=60&&std::abs(dx)>std::abs(dy))step_app_grid(dx<0?1:-1);
            else if(std::abs(dx)<12&&std::abs(dy)<12)tap(start_x,start_y);
            return;
        }
        if(screen==Screen::Connected&&!picker&&!media_pin()&&std::abs(dx)>100&&std::abs(dx)>std::abs(dy)*2){
            set_page(Page(std::clamp(int(active_page)+(dx<0?1:-1),int(Page::Remote),int(Page::Playing))));return;
        }
        if(std::abs(dx)<24&&std::abs(dy)<24)tap(start_x,start_y);
    }
};
}
int main(){
    sceIoMkdir(directory,0777);
    diagnostics_enabled=native_exists("ux0:data/apple-tv-remote/diagnostics.txt");
    if(diagnostics_enabled)write_artwork_file(startup_path,nullptr,0);
    startup_log(ATV_VERSION ": starting graphics");
    if(vita2d_init()<0)return 1;
    vita2d_set_clear_color(background);
    startup_log("Loading interface fonts");
    App app;
    if(!app.load_fonts()){vita2d_fini();return 1;}
    app.load_button_icons();
    startup_log("Loading local configuration");
    app.preferred_tv=last_tv_key();
    sceIoMkdir("ux0:data/apple-tv-remote/profiles",0777);
    if(!saved(endpoint_path))write_artwork_log(endpoint_path,"# Replace with Apple TV IPv4 address and Companion port",false);
    std::unique_ptr<Net> net;
    std::unique_ptr<ArtworkTls> artwork_tls;
    try{
        startup_log("Initializing crypto with Vita kernel RNG");
        initialize_crypto();
        startup_log("Crypto initialized; initializing network");
        net=std::make_unique<Net>();
        // Configure legacy OpenSSL locks before starting either network worker.
        try{artwork_tls=std::make_unique<ArtworkTls>();app.artwork=std::make_unique<ArtworkWorker>(artwork_tls->ready());}
        catch(const std::exception& e){startup_log(e.what());}
        if(artwork_tls&&artwork_tls->thread_safe()){
            try{app.media_worker=std::make_unique<NowPlayingWorker>();}
            catch(const std::exception& e){startup_log(e.what());}
        }
        startup_log("Creating remote network worker");
        app.worker=std::make_unique<RemoteWorker>();
        startup_log("Network initialized; starting mDNS discovery");
        app.scan();
        startup_log("Discovery started");
    }
    catch(const std::exception& e){app.status=e.what();startup_log(e.what());}
    sceCtrlSetSamplingMode(SCE_CTRL_MODE_ANALOG);
    sceTouchSetSamplingState(SCE_TOUCH_PORT_FRONT,SCE_TOUCH_SAMPLING_STATE_START);
    SceTouchPanelInfo info{};
    if(sceTouchGetPanelInfo(SCE_TOUCH_PORT_FRONT,&info)>=0&&info.maxDispX>info.minDispX&&info.maxDispY>info.minDispY){
        app.touch_min_x=info.minDispX;app.touch_max_x=info.maxDispX;
        app.touch_min_y=info.minDispY;app.touch_max_y=info.maxDispY;
    }
    uint32_t previous=0;
    StickDirection stick=StickDirection::None;
    constexpr uint32_t dpad=SCE_CTRL_UP|SCE_CTRL_DOWN|SCE_CTRL_LEFT|SCE_CTRL_RIGHT;
    constexpr uint32_t stick_buttons[]={0,SCE_CTRL_UP,SCE_CTRL_DOWN,SCE_CTRL_LEFT,SCE_CTRL_RIGHT};
    startup_log("Entering main loop");
    for(;;){
        SceCtrlData input{};
        const bool sampled=sceCtrlPeekBufferPositive(0,&input,1)>0;
        uint32_t now=previous;
        if(sampled){
            stick=left_stick_direction(stick,input.lx,input.ly);
            now=input.buttons;
            if(!(now&dpad))now|=stick_buttons[static_cast<unsigned>(stick)];
        }
        if(!app.keyboard&&(now&(SCE_CTRL_START|SCE_CTRL_SELECT))==(SCE_CTRL_START|SCE_CTRL_SELECT))break;
        if(net&&app.worker)try{app.handle(now&~previous,now,sampled);app.touch();}catch(const std::exception& e){app.reset();app.sync();app.status=e.what();startup_log(e.what());}
        previous=now;
        try{app.update_now_playing();}
        catch(const std::exception& e){
            startup_log(e.what());
            app.media_worker.reset();app.free_media_texture();app.now_playing={};
        }
        try{app.update_artwork();}catch(const std::exception& e){startup_log(e.what());app.artwork.reset();}
        app.draw();
    }
    sceTouchSetSamplingState(SCE_TOUCH_PORT_FRONT,SCE_TOUCH_SAMPLING_STATE_STOP);
    if(app.ime_module)sceSysmoduleUnloadModule(SCE_SYSMODULE_IME);
    app.media_worker.reset();app.free_media_texture();
    app.worker.reset();app.browser.reset();app.cleanup_artwork();artwork_tls.reset();net.reset();
    app.free_fonts();
    app.free_button_icons();
    vita2d_fini();return 0;
}
