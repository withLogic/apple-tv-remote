// Wire fields follow pyatv's MRP protobuf schemas (MIT).
#include "atv/media.hpp"
#include <cstring>
#include <cmath>
#include <algorithm>
#include <stdexcept>
namespace atv {
namespace {
void need(bool ok){if(!ok)throw std::runtime_error("Invalid MRP message");}
std::string media_text(const Bytes& b,size_t start,size_t size){
    std::string text;
    const auto end=start+size;
    for(size_t i=start;i<end&&text.size()<256;){
        const auto lead=b[i];
        if(lead<128){
            text.push_back(lead<32||lead==127?' ':char(lead));
            ++i;continue;
        }
        const unsigned length=lead>=0xc2&&lead<=0xdf?2:lead>=0xe0&&lead<=0xef?3:lead>=0xf0&&lead<=0xf4?4:0;
        if(!length||length>end-i){text.push_back('?');++i;continue;}
        uint32_t code=lead&uint8_t((1u<<(7-length))-1);
        bool valid=true;
        for(unsigned j=1;j<length;++j){
            valid=valid&&(b[i+j]&0xc0)==0x80;
            code=(code<<6)|(b[i+j]&0x3f);
        }
        const unsigned minimum=length==2?0x80:length==3?0x800:0x10000;
        if(!valid||code<minimum||(code>=0xd800&&code<=0xdfff)||code>0x10ffff){
            text.push_back('?');++i;continue;
        }
        if(text.size()+length>256)break;
        text.append(reinterpret_cast<const char*>(b.data()+i),length);
        i+=length;
    }
    return text;
}
struct Field {uint32_t tag;unsigned wire;uint64_t number;size_t start,size;};
struct Message {
    const Bytes& b;std::vector<Field> fields;
    uint64_t var(size_t& p,size_t end)const{
        uint64_t n=0;for(unsigned i=0;i<10;++i){
            need(p<end);auto v=b[p++];need(i<9||v<=1);
            n|=uint64_t(v&127)<<(7*i);if(!(v&128))return n;
        }throw std::runtime_error("Invalid MRP varint");
    }
    Message(const Bytes& bytes,size_t p,size_t end):b(bytes){
        need(end<=b.size()&&p<=end);
        while(p<end){
            auto key=var(p,end);need(key>=8&&(key>>3)<=0x1fffffff&&fields.size()<16384);
            Field f{uint32_t(key>>3),unsigned(key&7),0,0,0};
            if(f.wire==0)f.number=var(p,end);
            else if(f.wire==2){auto n=var(p,end);need(n<=end-p);f.start=p;f.size=size_t(n);p+=f.size;}
            else if(f.wire==1||f.wire==5){unsigned n=f.wire==1?8:4;need(n<=end-p);for(unsigned i=0;i<n;++i)f.number|=uint64_t(b[p++])<<(8*i);}
            else need(false);
            fields.push_back(f);
        }
    }
    const Field* find(unsigned tag,unsigned wire)const{for(auto& f:fields)if(f.tag==tag&&f.wire==wire)return &f;return nullptr;}
    Message child(const Field& f)const{return Message(b,f.start,f.start+f.size);}
    Bytes bytes(const Field& f,size_t limit)const{
        return f.size<=limit?Bytes(b.begin()+f.start,b.begin()+f.start+f.size):Bytes{};
    }
    std::string str(unsigned tag)const{
        auto f=find(tag,2);return f?media_text(b,f->start,f->size):std::string{};
    }
    std::optional<double> decimal(unsigned tag,unsigned wire)const{
        auto f=find(tag,wire);if(!f)return {};
        double d=0;if(wire==1){std::memcpy(&d,&f->number,8);}else{uint32_t v=uint32_t(f->number);float fl;std::memcpy(&fl,&v,4);d=fl;}
        if(!std::isfinite(d))return {};
        return d;
    }
};
void varint(Bytes& b,uint64_t value){
    while(value>=128){b.push_back(uint8_t(value)|0x80);value>>=7;}
    b.push_back(uint8_t(value));
}
void integer(Bytes& b,unsigned tag,uint64_t value){varint(b,uint64_t(tag)<<3);varint(b,value);}
void binary(Bytes& b,unsigned tag,const Bytes& data){
    varint(b,(uint64_t(tag)<<3)|2);varint(b,data.size());b.insert(b.end(),data.begin(),data.end());
}
void string(Bytes& b,unsigned tag,const std::string& value){binary(b,tag,ascii(value));}
void real(Bytes& b,unsigned tag,double value){
    varint(b,(uint64_t(tag)<<3)|1);
    uint64_t bits;std::memcpy(&bits,&value,sizeof(bits));
    for(unsigned i=0;i<8;++i)b.push_back(uint8_t(bits>>(i*8)));
}
Bytes message(unsigned type,unsigned extension,const Bytes& payload,const std::string& identifier={}){
    Bytes b;integer(b,1,type);
    if(!identifier.empty())string(b,2,identifier);
    binary(b,extension,payload);return b;
}
constexpr size_t max_artwork=512*1024;
using PlayerKey=std::pair<std::string,std::string>;
PlayerKey player_key(const Message& path){
    PlayerKey key;
    if(auto c=path.find(2,2))key.first=path.child(*c).str(2);
    if(auto p=path.find(3,2))key.second=path.child(*p).str(1);
    return key;
}
std::optional<uint32_t> queue_location(const Message& queue){
    auto loc=queue.find(1,0);
    if(loc&&loc->number<=INT32_MAX)return uint32_t(loc->number);
    if(!loc&&queue.find(2,2))return 0; // protobuf default location
    return {};
}
const Field* queue_item(const Message& queue,uint32_t index){
    for(auto& f:queue.fields)if(f.tag==2&&f.wire==2&&index--==0)return &f;
    return nullptr;
}
void apply_info(MediaSnapshot& out,const Message& meta,bool item){
    auto put=[](std::string& to,std::string from){if(!from.empty())to=std::move(from);};
    put(out.title,meta.str(item?1:9));
    put(out.artist,meta.str(item?7:2));
    if(item&&out.artist.empty())put(out.artist,meta.str(2));
    put(out.album,meta.str(item?6:1));
    if(auto v=meta.decimal(item?14:3,1);v&&*v>0)out.duration=v;
    if(auto v=meta.decimal(item?35:4,1);v&&*v>=0)out.elapsed=v;
    if(auto v=meta.decimal(item?39:5,5);v&&std::abs(*v)<=16)out.rate=v;
}
void apply_item(MediaSnapshot& out,const Message& item,size_t art_limit){
    out.item=item.str(1);
    if(auto m=item.find(2,2))apply_info(out,item.child(*m),true);
    if(auto art=item.find(3,2))out.artwork=item.bytes(*art,art_limit);
}
MediaSnapshot state_snapshot(const Message& state,size_t art_limit){
    MediaSnapshot out;
    if(auto f=state.find(6,0);f&&f->number<=5)out.state=PlaybackState(f->number);
    out.app=state.str(5);out.bundle=state.str(4);
    if(auto path=state.find(9,2)){
        auto p=state.child(*path);
        if(auto c=p.find(2,2)){
            auto client=p.child(*c);auto name=client.str(7),id=client.str(2);
            if(!name.empty())out.app=name;
            if(!id.empty())out.bundle=id;
        }
    }
    if(auto info=state.find(1,2))apply_info(out,state.child(*info),false);
    if(auto q=state.find(3,2)){
        auto queue=state.child(*q);
        if(auto location=queue_location(queue))
            if(auto item=queue_item(queue,*location))apply_item(out,queue.child(*item),art_limit);
    }
    return out;
}
void merge(MediaSnapshot& into,MediaSnapshot patch,uint64_t now){
    // Item changes invalidate the previous artwork and timeline.
    if((!patch.item.empty()&&!into.item.empty()&&patch.item!=into.item)||
       (!patch.title.empty()&&!into.title.empty()&&patch.title!=into.title&&
        (patch.item.empty()||into.item.empty()))){
        MediaSnapshot fresh;
        fresh.app=std::move(into.app);fresh.bundle=std::move(into.bundle);fresh.state=into.state;
        into=std::move(fresh);
    }
    if(patch.elapsed){into.elapsed=patch.elapsed;into.position_time=now;}
    else if(into.elapsed&&((patch.state!=PlaybackState::Unknown&&patch.state!=into.state)||
                           (patch.rate&&patch.rate!=into.rate))){
        into.elapsed=media_position(into,now);into.position_time=now;
    }
    if(patch.state!=PlaybackState::Unknown)into.state=patch.state;
    if(patch.duration)into.duration=patch.duration;
    if(patch.rate)into.rate=patch.rate;
    if(!patch.title.empty())into.title=std::move(patch.title);
    if(!patch.artist.empty())into.artist=std::move(patch.artist);
    if(!patch.album.empty())into.album=std::move(patch.album);
    if(!patch.app.empty())into.app=std::move(patch.app);
    if(!patch.bundle.empty())into.bundle=std::move(patch.bundle);
    if(!patch.item.empty())into.item=std::move(patch.item);
    if(!patch.artwork.empty())into.artwork=std::move(patch.artwork);
}
}
std::optional<MediaSnapshot> decode_mrp_state(const Bytes& bytes){
    if(bytes.empty()||bytes.size()>4*1024*1024)return {};
    try{
        Message root(bytes,0,bytes.size());auto type=root.find(1,0),payload=root.find(9,2);
        if(!type||type->number!=4||!payload)return {};
        return state_snapshot(root.child(*payload),2*1024*1024);
    }catch(const std::exception&){return {};}
}

std::optional<double> media_position(const MediaSnapshot& snapshot,uint64_t now){
    if(!snapshot.elapsed)return {};
    double position=*snapshot.elapsed;
    if(snapshot.state==PlaybackState::Playing&&now>snapshot.position_time)
        position+=double(now-snapshot.position_time)/1000000*std::max(0.0,snapshot.rate.value_or(1.0));
    if(snapshot.duration)position=std::min(position,*snapshot.duration);
    return position;
}

std::optional<MediaTracker::Player> MediaTracker::current_player()const{
    if(active.first.empty())return {};
    auto selection=selected_players.find(active.first);
    if(selection!=selected_players.end()&&!selection->second.empty()){
        Player key{active.first,selection->second};
        return players.count(key)?std::optional<Player>(key):std::nullopt;
    }
    std::optional<Player> match;
    bool ambiguous=false;
    for(auto it=players.lower_bound(active);it!=players.end()&&it->first.first==active.first;++it){
        if(it->second.default_player)return it->first;
        if(match)ambiguous=true;
        else match=it->first;
    }
    return ambiguous?std::nullopt:match;
}
const MediaSnapshot* MediaTracker::current()const{
    auto player=current_player();
    return player?&players.at(*player).snapshot:nullptr;
}
bool MediaTracker::receive(const Bytes& bytes,uint64_t now){
    if(bytes.empty()||bytes.size()>2*1024*1024)return false;
    try{
        Message root(bytes,0,bytes.size());
        const auto t=root.find(1,0);
        if(!t)return false;
        const auto previous=current_player();
        Player updated;
        const auto identifier=root.str(2);
        if(identifier.compare(0,13,"vita-artwork-")==0){
            auto payload=root.find(9,2);
            if(t->number!=4||identifier!=artwork_request_id||!payload||!previous||*previous!=artwork_player)return false;
            artwork_request_id.clear();
            auto& entry=players.at(*previous);
            auto result=state_snapshot(root.child(*payload),max_artwork);
            // Correlate the reply with the original item even if another title is now active.
            if(result.artwork.empty()||entry.snapshot.item!=artwork_item||entry.artwork_id!=artwork_id||
               entry.location!=artwork_location||(!result.item.empty()&&result.item!=artwork_item)||
               (!result.bundle.empty()&&result.bundle!=previous->first))return false;
            entry.snapshot.artwork=std::move(result.artwork);
            return true;
        }
        if(t->number==46||t->number==47){
            const auto payload=root.find(t->number==46?50:51,2);
            if(!payload)return false;
            auto event=root.child(*payload);
            const auto field=event.find(1,2);
            if(t->number==46){
                client_announced=true;
                active={field?event.child(*field).str(2):std::string{},{}};
            }else if(field){
                auto key=player_key(event.child(*field));
                if(key.first.empty())return false;
                if(!selected_players.count(key.first)&&selected_players.size()>=32){
                    auto drop=selected_players.begin();
                    if(drop->first==active.first)++drop;
                    if(drop!=selected_players.end())selected_players.erase(drop);
                }
                selected_players[key.first]=key.second;
                // Some receivers send player selection without a client event.
                // Once explicit client selection is available, respect it.
                if(!client_announced)active={key.first,{}};
            }
        }else if(t->number==4){
            const auto payload=root.find(9,2);
            if(!payload)return false;
            auto state=root.child(*payload);
            const auto path=state.find(9,2);
            if(path)updated=player_key(state.child(*path));
            else if(previous&&
                    (state.str(4).empty()||state.str(4)==previous->first))updated=*previous;
            else return false;
            if(updated.first.empty())return false;
            auto patch=state_snapshot(state,max_artwork);
            if(!players.count(updated)&&players.size()>=16){
                auto oldest=std::min_element(players.begin(),players.end(),[&](const auto& a,const auto& b){
                    if(previous&&a.first==*previous)return false;
                    if(previous&&b.first==*previous)return true;
                    return a.second.seen<b.second.seen;
                });
                players.erase(oldest);
            }
            auto& entry=players[updated];
            if((!patch.item.empty()&&patch.item!=entry.snapshot.item)||
               (!patch.title.empty()&&!entry.snapshot.title.empty()&&patch.title!=entry.snapshot.title&&patch.item.empty())){
                entry.artwork_id.clear();entry.artwork_available.reset();entry.requested=false;entry.location.reset();
            }
            entry.seen=++sequence;
            if(path){
                auto player=state.child(*path);
                auto encoded=state.bytes(*path,8192);if(!encoded.empty())entry.path=std::move(encoded);
                if(auto p=player.find(3,2)){
                    auto details=player.child(*p);
                    if(auto flag=details.find(3,0))entry.default_player=flag->number!=0;
                }
                if(updated.second=="MediaRemote-DefaultPlayer")entry.default_player=true;
            }
            if(auto q=state.find(3,2)){
                auto queue=state.child(*q);
                auto location=queue_location(queue);
                if(location){
                    if(auto item=queue_item(queue,*location)){
                        auto details=queue.child(*item);
                        if(auto metadata=details.find(2,2)){
                            auto meta=details.child(*metadata);
                            auto id=meta.str(80);
                            if(!id.empty()&&id!=entry.artwork_id){
                                entry.snapshot.artwork.clear();entry.requested=false;
                                entry.artwork_id=std::move(id);entry.artwork_available.reset();
                            }
                            if(auto flag=meta.find(19,0))entry.artwork_available=flag->number!=0;
                        }
                        entry.location=location;
                    }else{
                        entry.location.reset();entry.requested=false;
                        entry.artwork_id.clear();entry.artwork_available.reset();
                        auto& old=entry.snapshot;
                        MediaSnapshot empty;empty.app=old.app;empty.bundle=old.bundle;empty.state=old.state;
                        old=std::move(empty);
                    }
                }else if(!queue.find(2,2)){
                    // A queue explicitly present but empty means playback ended,
                    // not that the previous programme is still current.
                    entry.location.reset();entry.requested=false;
                    entry.artwork_id.clear();entry.artwork_available.reset();
                    auto& old=entry.snapshot;
                    MediaSnapshot empty;empty.app=old.app;empty.bundle=old.bundle;empty.state=old.state;
                    old=std::move(empty);
                }
            }
            if(auto flag=state.find(6,0);flag&&flag->number==0)entry.snapshot.state=PlaybackState::Unknown;
            merge(entry.snapshot,std::move(patch),now);
        }else if(t->number==56||t->number==57){
            const auto payload=root.find(t->number==56?60:61,2);
            if(!payload)return false;
            auto event=root.child(*payload);
            const auto path=event.find(2,2);
            auto key=path?std::optional<Player>(player_key(event.child(*path))):previous;
            if(!key||!players.count(*key))return false;
            auto& entry=players.at(*key);
            if(entry.snapshot.item.empty())return false;
            for(const auto& f:event.fields){
                if(f.tag!=1||f.wire!=2)continue;
                auto item=event.child(f);
                if(item.str(1)!=entry.snapshot.item)continue;
                MediaSnapshot patch;
                apply_item(patch,item,max_artwork);
                if(auto metadata=item.find(2,2)){
                    auto meta=item.child(*metadata);
                    if(auto id=meta.find(80,2);id&&meta.str(80)!=entry.artwork_id){
                        entry.artwork_id=meta.str(80);entry.snapshot.artwork.clear();entry.requested=false;
                    }
                    if(auto flag=meta.find(19,0)){
                        entry.artwork_available=flag->number!=0;
                        if(!*entry.artwork_available){entry.snapshot.artwork.clear();entry.requested=false;}
                    }
                }
                merge(entry.snapshot,std::move(patch),now);
                return previous&&*previous==*key;
            }
            return false;
        }else if(t->number==55){
            auto payload=root.find(59,2);if(!payload)return false;
            auto event=root.child(*payload);
            auto field=event.find(1,2);if(!field)return false;
            auto client=event.child(*field);
            auto bundle=client.str(2),name=client.str(7);
            if(bundle.empty()||name.empty())return false;
            for(auto& item:players)if(item.first.first==bundle)item.second.snapshot.app=name;
            return previous&&previous->first==bundle;
        }else if(t->number==53||t->number==54){
            const auto payload=root.find(t->number==53?57:58,2);
            if(!payload)return false;
            auto event=root.child(*payload);
            const auto field=event.find(1,2);
            if(!field)return false;
            auto nested=event.child(*field);
            if(t->number==54){
                auto key=player_key(nested);players.erase(key);
                auto selected=selected_players.find(key.first);
                if(selected!=selected_players.end()&&selected->second==key.second)selected_players.erase(selected);
            }
            else{
                const auto bundle=nested.str(2);
                if(active.first==bundle)active={};
                selected_players.erase(bundle);
                for(auto i=players.lower_bound({bundle,{}});i!=players.end()&&i->first.first==bundle;)
                    i=players.erase(i);
            }
        }else return false;
        const auto next=current_player();
        for(auto& e:players)if(!next||e.first!=*next){
            e.second.snapshot.artwork.clear();e.second.requested=false;
        }
        if(previous!=next)artwork_request_id.clear();
        return previous!=next||(next&&*next==updated);
    }catch(const std::exception&){return false;}
}
Bytes MediaTracker::request_artwork(uint64_t now){
    const auto player=current_player();
    if(!player)return {};
    auto& entry=players.at(*player);
    if(!entry.requested)entry.artwork_attempts=0;
    if(entry.requested&&(!now||now<entry.artwork_requested_at||
       now-entry.artwork_requested_at<30000000||entry.artwork_attempts>=3))return {};
    if(!entry.location||entry.snapshot.item.empty()||!entry.snapshot.artwork.empty()||
       (entry.artwork_available&&!*entry.artwork_available))return {};
    Bytes payload;
    integer(payload,1,*entry.location);integer(payload,2,1);
    real(payload,4,256);real(payload,5,256);integer(payload,13,1);
    if(!entry.path.empty())binary(payload,14,entry.path);
    entry.requested=true;
    ++entry.artwork_attempts;entry.artwork_requested_at=now;
    artwork_player=*player;artwork_item=entry.snapshot.item;artwork_id=entry.artwork_id;artwork_location=entry.location;
    artwork_request_id="vita-artwork-"+std::to_string(++sequence);
    return message(32,37,payload,artwork_request_id);
}
Bytes mrp_device_info(const std::string& client_id){
    Bytes b;
    string(b,1,client_id);string(b,2,"Vita Remote");string(b,3,"iPhone");string(b,4,"20H19");
    string(b,5,"com.apple.TVRemote");string(b,6,"344.28");integer(b,7,1);integer(b,8,108);
    integer(b,9,1);integer(b,10,1);string(b,12,"com.apple.TVMusic");integer(b,13,1);
    integer(b,14,1);integer(b,15,1);integer(b,17,2);integer(b,21,1);integer(b,22,1);
    return message(15,20,b,"device-info");
}
Bytes mrp_connection_state(){return message(38,42,{8,2});}
Bytes mrp_updates_config(){return message(16,21,{8,1,16,1},"updates-config");}
}
