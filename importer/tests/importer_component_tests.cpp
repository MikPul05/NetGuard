#include <catch2/catch_test_macros.hpp>

#include <algorithm>
#include <string>
#include <vector>

#include <pcap/pcap.h>

#include "flow_extractor/decoded_packet.h"
#include "flow_extractor/flow_extractor.h"
#include "flow_extractor/packet_decoder.h"
#include "flow_extractor/flow_serializer.h"
#include "pcap_importer/input_file.h"
#include "pcap_importer/packet_reader.h"
#include "pcap_importer/validate_link.h"

namespace
{
    void set_u16(std::vector<unsigned char>& bytes, std::size_t offset, std::uint16_t value)
    {
        bytes[offset] = static_cast<unsigned char>(value >> 8);
        bytes[offset + 1] = static_cast<unsigned char>(value & 0xFF);
    }

    Packet make_ipv4_udp_packet()
    {
        // Ethernet 14 bytes + IPv4 20 bytes + UDP 8 bytes
        Packet packet{};
        packet.data.resize(42, 0);

        set_u16(packet.data, 12, 0x0800); // EtherType: IPv4

        packet.data[14] = 0x45;          // IPv4, header length 20 bytes
        set_u16(packet.data, 16, 28);    // IPv4 total length
        packet.data[23] = 17;            // UDP

        packet.data[26] = 192;
        packet.data[27] = 168;
        packet.data[28] = 1;
        packet.data[29] = 10;

        packet.data[30] = 8;
        packet.data[31] = 8;
        packet.data[32] = 8;
        packet.data[33] = 8;

        set_u16(packet.data, 34, 53000); // Source port
        set_u16(packet.data, 36, 53);    // Destination port
        set_u16(packet.data, 38, 8);     // UDP length

        packet.header.ts.tv_sec = 10;
        packet.header.ts.tv_usec = 250000;
        packet.header.caplen = static_cast<bpf_u_int32>(packet.data.size());
        packet.header.len = packet.header.caplen;

        return packet;
    }

    Packet make_ipv4_tcp_packet()
    {
        // Ethernet 14 bytes + IPv4 20 bytes + TCP 20 bytes
        Packet packet{};
        packet.data.resize(54, 0);

        set_u16(packet.data, 12, 0x0800); // EtherType: IPv4

        packet.data[14] = 0x45;          // IPv4, header length 20 bytes
        set_u16(packet.data, 16, 40);    // IPv4 total length
        packet.data[23] = 6;             // TCP

        packet.data[26] = 10;
        packet.data[27] = 0;
        packet.data[28] = 0;
        packet.data[29] = 1;

        packet.data[30] = 203;
        packet.data[31] = 0;
        packet.data[32] = 113;
        packet.data[33] = 5;

        set_u16(packet.data, 34, 51514); // Source port
        set_u16(packet.data, 36, 443);   // Destination port
        packet.data[46] = 0x50;          // TCP header length: 20 bytes
        packet.data[47] = 0x02;          // SYN flag

        packet.header.caplen = static_cast<bpf_u_int32>(packet.data.size());
        packet.header.len = packet.header.caplen;

        return packet;
    }

    Packet make_ipv6_udp_packet()
    {
        // Ethernet 14 bytes + IPv6 40 bytes + UDP 8 bytes
        Packet packet{};
        packet.data.resize(62, 0);

        set_u16(packet.data, 12, 0x86DD); // EtherType: IPv6

        packet.data[14] = 0x60;          // IPv6 version
        set_u16(packet.data, 18, 8);     // IPv6 payload length
        packet.data[20] = 17;            // Next Header: UDP

        // Source: 2001:0db8::1
        packet.data[22] = 0x20;
        packet.data[23] = 0x01;
        packet.data[24] = 0x0D;
        packet.data[25] = 0xB8;
        packet.data[37] = 0x01;

        // Destination: 2001:0db8::2
        packet.data[38] = 0x20;
        packet.data[39] = 0x01;
        packet.data[40] = 0x0D;
        packet.data[41] = 0xB8;
        packet.data[53] = 0x02;

        set_u16(packet.data, 54, 53000);
        set_u16(packet.data, 56, 53);
        set_u16(packet.data, 58, 8);

        packet.header.caplen = static_cast<bpf_u_int32>(packet.data.size());
        packet.header.len = packet.header.caplen;

        return packet;
    }
}

TEST_CASE("Ethernet link type is accepted")
{
    pcap_t* capture = pcap_open_dead(DLT_EN10MB, 65535);
    REQUIRE(capture != nullptr);

    std::string error;
    CHECK(validate_link_type(capture, error));
    pcap_close(capture);
}

TEST_CASE("Non-Ethernet link type is rejected")
{
    pcap_t* capture = pcap_open_dead(DLT_NULL, 65535);
    REQUIRE(capture != nullptr);

    std::string error;
    CHECK_FALSE(validate_link_type(capture, error));
    CHECK_FALSE(error.empty());
    pcap_close(capture);
}

TEST_CASE("Opening a missing capture file returns an error")
{
    std::string error;
    pcap_t* capture = open_capture_file("whatever.pcap", error);

    CHECK(capture == nullptr);
    CHECK_FALSE(error.empty());
}

TEST_CASE("IPv4 UDP packet is decoded into addresses and ports")
{
    const Packet packet = make_ipv4_udp_packet();
    DecodedPacket decoded{};
    std::string error;

    REQUIRE(decode_packet(packet, decoded, error));

    CHECK(decoded.protocol == 17);
    CHECK(decoded.source_ip == "192.168.1.10");
    CHECK(decoded.destination_ip == "8.8.8.8");
    CHECK(decoded.source_port == 53000);
    CHECK(decoded.destination_port == 53);
    CHECK(decoded.packet_length == 28);
}

TEST_CASE("IPv4 TCP packet is decoded with ports and SYN flag")
{
    const Packet packet = make_ipv4_tcp_packet();
    DecodedPacket decoded{};
    std::string error;

    REQUIRE(decode_packet(packet, decoded, error));

    CHECK(decoded.protocol == 6);
    CHECK(decoded.source_port == 51514);
    CHECK(decoded.destination_port == 443);
    CHECK((decoded.tcp_flags & 0x02) != 0);
}

TEST_CASE("IPv6 UDP packet is decoded")
{
    const Packet packet = make_ipv6_udp_packet();
    DecodedPacket decoded{};
    std::string error;

    REQUIRE(decode_packet(packet, decoded, error));

    CHECK(decoded.protocol == 17);
    CHECK(decoded.source_ip == "2001:0db8:0000:0000:0000:0000:0000:0001");
    CHECK(decoded.destination_ip == "2001:0db8:0000:0000:0000:0000:0000:0002");
    CHECK(decoded.source_port == 53000);
    CHECK(decoded.destination_port == 53);
}

TEST_CASE("Truncated IPv4 packet is rejected")
{
    Packet packet = make_ipv4_udp_packet();
    packet.data.pop_back();

    DecodedPacket decoded{};
    std::string error;

    CHECK_FALSE(decode_packet(packet, decoded, error));
    CHECK_FALSE(error.empty());
}

TEST_CASE("Fragmented IPv4 packet is rejected")
{
    Packet packet = make_ipv4_udp_packet();
    packet.data[21] = 0x01; // Non-zero IPv4 fragment offset

    DecodedPacket decoded{};
    std::string error;

    CHECK_FALSE(decode_packet(packet, decoded, error));
    CHECK(error == "Fragmented IPv4 packets are not supported");
}

TEST_CASE("Packets with the same direction and tuple are aggregated into one flow")
{
    Packet first = make_ipv4_udp_packet();
    Packet second = make_ipv4_udp_packet();
    second.header.ts.tv_usec = 750000;

    FlowExtractor extractor;
    REQUIRE(extractor.process_packet(first));
    REQUIRE(extractor.process_packet(second));

    const std::vector<Flow> flows = extractor.finish();
    REQUIRE(flows.size() == 1);
    CHECK(flows[0].packet_count == 2);
    CHECK(flows[0].bytes_transferred == 56);
    CHECK(flows[0].duration.count() == 500000);
    CHECK(flows[0].source_ip == "192.168.1.10");
    CHECK(flows[0].destination_ip == "8.8.8.8");
}

TEST_CASE("Flow extractor processes packets with pre-parsed VLAN metadata")
{
    Packet packet = make_ipv4_udp_packet();
    packet.data.insert(packet.data.begin() + 12, 4, 0);
    packet.data[12] = 0x81;
    packet.data[13] = 0x00;
    packet.data[14] = 0x00;
    packet.data[15] = 42;
    packet.header.caplen = static_cast<bpf_u_int32>(packet.data.size());
    packet.header.len = packet.header.caplen;

    std::uint16_t ethernet_type = 0;
    std::uint16_t ip_offset = 0;
    std::vector<std::uint16_t> vlan_ids;
    std::string error;
    REQUIRE(extract_ethernet_type(packet, ethernet_type, ip_offset, vlan_ids, error));
    REQUIRE(ethernet_type == 0x0800);
    REQUIRE(ip_offset == 18);
    REQUIRE(vlan_ids.size() == 1);
    REQUIRE(vlan_ids[0] == 42);

    FlowExtractor extractor;
    REQUIRE(extractor.process_packet(packet, ethernet_type, ip_offset, vlan_ids, &error));

    const std::vector<Flow> flows = extractor.finish();
    REQUIRE(flows.size() == 1);
    CHECK(flows[0].source_ip == "192.168.1.10");
    CHECK(flows[0].destination_ip == "8.8.8.8");
    REQUIRE(flows[0].vlan_ids.size() == 1);
    CHECK(flows[0].vlan_ids[0] == 42);
}

TEST_CASE("Reverse packet direction creates a separate flow")
{
    Packet forward = make_ipv4_udp_packet();
    Packet reverse = make_ipv4_udp_packet();

    for (std::size_t i = 0; i < 4; ++i)
    {
        std::swap(reverse.data[26 + i], reverse.data[30 + i]);
    }
    std::swap(reverse.data[34], reverse.data[36]);
    std::swap(reverse.data[35], reverse.data[37]);

    FlowExtractor extractor;
    REQUIRE(extractor.process_packet(forward));
    REQUIRE(extractor.process_packet(reverse));

    const std::vector<Flow> flows = extractor.finish();
    REQUIRE(flows.size() == 2);

    CHECK(
        ((flows[0].source_ip == "192.168.1.10" &&
         flows[0].destination_ip == "8.8.8.8" &&
         flows[1].source_ip == "8.8.8.8" &&
         flows[1].destination_ip == "192.168.1.10") ||
        (flows[1].source_ip == "192.168.1.10" &&
         flows[1].destination_ip == "8.8.8.8" &&
         flows[0].source_ip == "8.8.8.8" &&
         flows[0].destination_ip == "192.168.1.10"))
    );
}

TEST_CASE("Flow extraction counts TCP flags")
{
    Packet syn = make_ipv4_tcp_packet();
    Packet ack = make_ipv4_tcp_packet();
    ack.header.ts.tv_sec = 1;
    ack.data[47] = 0x10;

    FlowExtractor extractor;
    REQUIRE(extractor.process_packet(syn));
    REQUIRE(extractor.process_packet(ack));

    const std::vector<Flow> flows = extractor.finish();
    REQUIRE(flows.size() == 1);
    CHECK(flows[0].tcp_syn_count == 1);
    CHECK(flows[0].tcp_ack_count == 1);
    CHECK(flows[0].tcp_fin_count == 0);
    CHECK(flows[0].tcp_rst_count == 0);
}

TEST_CASE("Flow serializer writes the normalized JSONL fields")
{
    FlowExtractor extractor;
    REQUIRE(extractor.process_packet(make_ipv4_udp_packet()));
    const std::vector<Flow> flows = extractor.finish();
    REQUIRE(flows.size() == 1);

    const std::string json = serialize_flow_json(flows[0]);
    CHECK(json.find("\"schema_version\":1") != std::string::npos);
    CHECK(json.find("\"event_type\":\"netguard.normalized_flow\"") != std::string::npos);
    CHECK(json.find("\"source_ip\":\"192.168.1.10\"") != std::string::npos);
    CHECK(json.find("\"packet_count\":1") != std::string::npos);
    CHECK(json.find("\"icmpv6\":null") != std::string::npos);
    CHECK(json.find("\"tcp_flag_counts\":null") != std::string::npos);
}

TEST_CASE("Flow extraction rejects a malformed packet")
{
    Packet malformed = make_ipv4_udp_packet();
    malformed.data.pop_back();

    FlowExtractor extractor;
    CHECK_FALSE(extractor.process_packet(malformed));
    CHECK(extractor.finish().empty());
}
