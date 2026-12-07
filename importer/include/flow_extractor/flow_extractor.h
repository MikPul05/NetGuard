#ifndef NETGUARD_FLOW_EXTRACTOR_H
#define NETGUARD_FLOW_EXTRACTOR_H
#include <string>
#include <unordered_map>
#include <vector>
#include "flow.h"

struct Packet;

class FlowExtractor
{
    private:
        std::vector<Flow> flows;
        std::unordered_map<FlowKey, Flow, FlowKeyHash> active_flows;

    public:
        bool process_packet(const Packet&, std::string* error_message = nullptr);
        bool process_packet(const Packet&, std::uint16_t ethernet_type, std::uint16_t ip_offset, const std::vector<std::uint16_t>& vlan_ids, std::string* error_message = nullptr);

        std::vector<Flow> finish();

};

#endif //NETGUARD_FLOW_EXTRACTOR_H
