#pragma once
#include "atv/codec.hpp"
#include <optional>
namespace atv {
enum class PlaybackState {Unknown,Playing,Paused,Stopped,Interrupted,Seeking};
struct MediaSnapshot {
    std::string title,artist,album,app,bundle,item;
    PlaybackState state=PlaybackState::Unknown;
    std::optional<double> duration,elapsed,rate;
    Bytes artwork;
    uint64_t position_time=0;
};
// Decode a complete MRP ProtocolMessage SET_STATE snapshot.
// Other message types, malformed messages and partial packets are rejected.
// Transport and active-player selection are intentionally separate.
std::optional<MediaSnapshot> decode_mrp_state(const Bytes&);
std::optional<double> media_position(const MediaSnapshot&,uint64_t now);

// Tracks MRP state from the player designated by the TV.
class MediaTracker {
public:
    bool receive(const Bytes&,uint64_t now);
    const MediaSnapshot* current()const;
    Bytes request_artwork(uint64_t now=0);
private:
    using Player=std::pair<std::string,std::string>;
    struct Entry {
        MediaSnapshot snapshot;
        Bytes path;
        std::optional<uint32_t> location;
        std::optional<bool> artwork_available;
        std::string artwork_id;
        bool requested=false,default_player=false;
        unsigned artwork_attempts=0;
        uint64_t artwork_requested_at=0;
        uint64_t seen=0;
    };
    std::map<Player,Entry> players;
    // Player selection is per client; a background player's update must not
    // change the globally selected client.
    std::map<std::string,std::string> selected_players;
    bool client_announced=false;
    Player active,artwork_player;
    std::string artwork_request_id,artwork_item,artwork_id;
    std::optional<uint32_t> artwork_location;
    uint64_t sequence=0;
    std::optional<Player> current_player()const;
};
Bytes mrp_device_info(const std::string& client_id);
Bytes mrp_connection_state();
Bytes mrp_updates_config();
}
