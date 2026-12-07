#include "../../include/pcap_importer/validate_link.h"

bool validate_link_type(pcap_t* capture, std::string& error_message)
{
    // This importer supports Ethernet captures only.
    // DLT_EN10MB identifies Ethernet.
    //https://www.tcpdump.org/linktypes.html
    if (pcap_datalink(capture) == DLT_EN10MB)
    {
        return true;
    }
    else
    {
        error_message = "Unsupported link type :p";
        return false;
    }
}
