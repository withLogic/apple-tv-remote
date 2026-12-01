#include "atv/client.hpp"
#include <iostream>
#include <fstream>
#include <stdexcept>
#include <map>
#include <iterator>
#include <cerrno>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
using SocketHandle=SOCKET;
#else
#include <sys/socket.h>
#include <netdb.h>
#include <unistd.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <fcntl.h>
using SocketHandle=int;
#endif
namespace {
using namespace atv;
class Socket:public Transport {
#ifdef _WIN32
    SocketHandle fd=INVALID_SOCKET;
    bool valid()const{return fd!=INVALID_SOCKET;}
    void close_socket(){if(valid())closesocket(fd);fd=INVALID_SOCKET;}
#else
    SocketHandle fd=-1;
    bool valid()const{return fd>=0;}
    void close_socket(){if(valid())::close(fd);fd=-1;}
#endif
public:
    Socket(const char* host,const char* port){
        addrinfo hints{},*res=nullptr;hints.ai_socktype=SOCK_STREAM;hints.ai_family=AF_UNSPEC;
        if(getaddrinfo(host,port,&hints,&res)!=0)throw std::runtime_error("address lookup failed");
        for(auto p=res;p;p=p->ai_next){fd=socket(p->ai_family,p->ai_socktype,p->ai_protocol);if(!valid())continue;
#ifdef _WIN32
            DWORD timeout=20000;setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,reinterpret_cast<const char*>(&timeout),sizeof(timeout));setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,reinterpret_cast<const char*>(&timeout),sizeof(timeout));
#else
            timeval timeout{20,0};setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
#endif
            if(connect(fd,p->ai_addr,int(p->ai_addrlen))==0)break;close_socket();
        }
        freeaddrinfo(res);if(!valid())throw std::runtime_error("connection failed");
    }
    ~Socket(){close_socket();}
    void write(const Bytes& b)override{size_t p=0;while(p<b.size()){
#ifdef _WIN32
        int n=send(fd,reinterpret_cast<const char*>(b.data()+p),int(b.size()-p),0);
#else
        auto n=send(fd,b.data()+p,b.size()-p,MSG_NOSIGNAL);
#endif
        if(n<=0)throw std::runtime_error("socket send failed");p+=size_t(n);}}
    Bytes read(size_t count)override{Bytes b(count);size_t p=0;while(p<count){
        auto n=recv(fd,reinterpret_cast<char*>(b.data()+p),int(count-p),0);
        if(n<=0)throw std::runtime_error("socket closed or receive timed out");p+=size_t(n);}return b;}
};
void save(const std::string& path,const Credentials& c){
    auto b=c.serialize();
#ifdef _WIN32
    std::ofstream f(path,std::ios::binary|std::ios::out|std::ios::trunc);f.write(reinterpret_cast<const char*>(b.data()),b.size());if(!f)throw std::runtime_error("credential save failed");
#else
    int fd=::open(path.c_str(),O_WRONLY|O_CREAT|O_EXCL,0600);
    if(fd<0)throw std::runtime_error("cannot create credential file (choose a new path)");
    size_t p=0;while(p<b.size()){auto n=::write(fd,b.data()+p,b.size()-p);if(n<=0){::close(fd);throw std::runtime_error("credential save failed");}p+=size_t(n);}if(::close(fd)!=0)throw std::runtime_error("credential close failed");
#endif
}
Credentials load(const std::string& path){std::ifstream f(path,std::ios::binary);if(!f)throw std::runtime_error("cannot read credentials");Bytes b;char ch;while(f.get(ch)){if(b.size()>=4096)throw std::runtime_error("credential file too large");b.push_back(uint8_t(ch));}return Credentials::deserialize(b);}
}
int main(int argc,char** argv){
#ifdef _WIN32
    WSADATA wsa{};if(WSAStartup(MAKEWORD(2,2),&wsa)!=0)return 1;
#endif
    try{
        if(argc<5){std::cerr<<"Usage: atv-cli pair HOST PORT FILE | atv-cli remote HOST PORT FILE [button]\n";return 2;}
        std::string mode=argv[1];if(mode!="pair"&&mode!="remote")throw std::runtime_error("unknown mode");
        Socket socket(argv[2],argv[3]);Client c(socket);
        if(mode=="pair"){c.begin_pairing();std::cout<<"Enter the four-digit PIN on your Apple TV: "<<std::flush;std::string pin;std::getline(std::cin,pin);auto creds=c.finish_pairing(pin);save(argv[4],creds);std::cout<<"Pairing credentials saved.\n";}
        else{
            auto creds=load(argv[4]);c.authenticate(creds);c.start_remote(creds);
            const std::map<std::string,Button> buttons={{"up",Button::Up},{"down",Button::Down},{"left",Button::Left},{"right",Button::Right},{"select",Button::Select},{"back",Button::Back},{"home",Button::Home},{"play",Button::PlayPause},{"volume-up",Button::VolumeUp},{"volume-down",Button::VolumeDown},{"sleep",Button::Sleep},{"wake",Button::Wake}};
            auto send=[&](const std::string& s){auto it=buttons.find(s);if(it==buttons.end()){std::cerr<<"Unknown button\n";return;}c.press(it->second);};
            if(argc>5)send(argv[5]);else{std::cout<<"Connected. up/down/left/right/select/back/home/play/volume-up/volume-down/sleep/wake; quit to exit.\n";std::string cmd;while(std::cout<<"> "&&std::getline(std::cin,cmd)&&cmd!="quit")send(cmd);}
        }
        return 0;
    }catch(const std::exception& e){std::cerr<<"Error: "<<e.what()<<"\n";return 1;}
}
