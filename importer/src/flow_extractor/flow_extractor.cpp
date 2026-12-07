#include "../../include/flow_extractor/flow_extractor.h"

#include "../../include/flow_extractor/packet_decoder.h"
#include "../../include/flow_extractor/decoded_packet.h"

void update_tcp_flag_counts(Flow& flow, const DecodedPacket& packet)
{
    if (packet.protocol != 6)
    {
        return; // Only TCP packets have TCP flags.
    }

    if ((packet.tcp_flags & 0x02) != 0) ++flow.tcp_syn_count;
    if ((packet.tcp_flags & 0x10) != 0) ++flow.tcp_ack_count;
    if ((packet.tcp_flags & 0x01) != 0) ++flow.tcp_fin_count;
    if ((packet.tcp_flags & 0x04) != 0) ++flow.tcp_rst_count;
}

bool FlowExtractor::process_packet(const Packet& packet, std::string* error_message)
{
    std::string local_error_message;
    std::string& reason = error_message == nullptr ? local_error_message : *error_message;

    std::uint16_t ethernet_type;
    std::uint16_t ip_offset;
    std::vector<std::uint16_t> vlan_ids;
    if (!extract_ethernet_type(packet, ethernet_type, ip_offset, vlan_ids, reason))
    {
        return false;
    }

    return process_packet(packet, ethernet_type, ip_offset, vlan_ids, error_message);
}

bool FlowExtractor::process_packet(const Packet& packet, std::uint16_t ethernet_type, std::uint16_t ip_offset, const std::vector<std::uint16_t>& vlan_ids, std::string* error_message)
{
    std::string local_error_message;
    std::string& reason = error_message == nullptr ? local_error_message : *error_message;
    DecodedPacket decoded_packet{};
    if (!decode_packet(packet, decoded_packet, reason, ethernet_type, ip_offset, vlan_ids))
    {
        return false;
    }

    FlowKey flow_key{};
    flow_key.source_ip = decoded_packet.source_ip;
    flow_key.destination_ip = decoded_packet.destination_ip;
    flow_key.source_port = decoded_packet.source_port;
    flow_key.destination_port = decoded_packet.destination_port;
    flow_key.vlan_ids = decoded_packet.vlan_ids;
    flow_key.protocol = decoded_packet.protocol;
    flow_key.icmp_type = decoded_packet.icmp_type;
    flow_key.icmp_code = decoded_packet.icmp_code;
    flow_key.icmp_identifier = decoded_packet.icmp_identifier;

    constexpr std::chrono::seconds idle_timeout = std::chrono::seconds(30);

    auto given_flow = active_flows.find(flow_key);

    if (given_flow != active_flows.end() && decoded_packet.timestamp - given_flow->second.last_packet_time > idle_timeout)
    {
        Flow completed_flow = given_flow->second;
        completed_flow.duration = given_flow->second.last_packet_time - given_flow->second.first_packet_time;
        flows.push_back(completed_flow);
        active_flows.erase(given_flow);
        given_flow = active_flows.end();
    }
    if (given_flow != active_flows.end())
    {
        Flow& flow = given_flow->second;
        flow.last_packet_time = decoded_packet.timestamp;
        flow.packet_count++;
        flow.bytes_transferred += decoded_packet.packet_length;
        update_tcp_flag_counts(flow, decoded_packet);
    }
    else
    {
        Flow flow{};
        flow.destination_ip = decoded_packet.destination_ip;
        flow.source_ip = decoded_packet.source_ip;
        flow.source_port = decoded_packet.source_port;
        flow.destination_port = decoded_packet.destination_port;
        flow.protocol = decoded_packet.protocol;
        flow.first_packet_time = decoded_packet.timestamp;
        flow.last_packet_time = decoded_packet.timestamp;
        flow.packet_count = 1;
        flow.bytes_transferred = decoded_packet.packet_length;
        flow.vlan_ids = decoded_packet.vlan_ids;
        flow.icmp_type = decoded_packet.icmp_type;
        flow.icmp_code = decoded_packet.icmp_code;
        flow.icmp_identifier = decoded_packet.icmp_identifier;
        update_tcp_flag_counts(flow, decoded_packet);
        active_flows[flow_key] = flow;
    }

    return true;
}

std::vector<Flow> FlowExtractor::finish()
{
    for (auto& entry : active_flows)
    {
        Flow& flow = entry.second;
        flow.duration = flow.last_packet_time - flow.first_packet_time;
        flows.push_back(flow);
    }
    active_flows.clear();
    return flows;
}
