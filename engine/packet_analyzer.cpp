
#include <iostream>
#include <fstream>
#include <vector>
#include <array>
#include <string>
#include <cstdint>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <algorithm>

using namespace std;

struct PacketInfo {
    uint32_t timestamp_sec = 0;
    uint32_t timestamp_usec = 0;

    string source_mac;
    string destination_mac;
    string source_ip;
    string destination_ip;
    string protocol = "Unknown";

    uint16_t source_port = 0;
    uint16_t destination_port = 0;

    unsigned int ttl = 0;
    size_t payload_length = 0;
};

uint16_t read16(const uint8_t* data, bool little) {
    if (little) {
        return uint16_t(data[0]) |
               (uint16_t(data[1]) << 8);
    }

    return (uint16_t(data[0]) << 8) |
           uint16_t(data[1]);
}

uint32_t read32(const uint8_t* data, bool little) {
    if (little) {
        return uint32_t(data[0]) |
               (uint32_t(data[1]) << 8) |
               (uint32_t(data[2]) << 16) |
               (uint32_t(data[3]) << 24);
    }

    return (uint32_t(data[0]) << 24) |
           (uint32_t(data[1]) << 16) |
           (uint32_t(data[2]) << 8) |
           uint32_t(data[3]);
}

string formatMAC(const uint8_t* data) {
    ostringstream output;

    for (int i = 0; i < 6; i++) {
        if (i != 0) {
            output << ":";
        }

        output << hex
               << setw(2)
               << setfill('0')
               << unsigned(data[i]);
    }

    return output.str();
}

string formatIPv4(const uint8_t* data) {
    ostringstream output;

    for (int i = 0; i < 4; i++) {
        if (i != 0) {
            output << ".";
        }

        output << unsigned(data[i]);
    }

    return output.str();
}

bool parsePacket(
    const vector<uint8_t>& frame,
    PacketInfo& packet
) {
    if (frame.size() < 14) {
        return false;
    }

    packet.destination_mac = formatMAC(frame.data());
    packet.source_mac = formatMAC(frame.data() + 6);

    uint16_t etherType = read16(
        frame.data() + 12, false
    );

    size_t offset = 14;

    // Handle VLAN-tagged Ethernet frames.
    while (
        etherType == 0x8100 ||
        etherType == 0x88A8
    ) {
        if (frame.size() < offset + 4) {
            return false;
        }

        etherType = read16(
            frame.data() + offset + 2,
            false
        );

        offset += 4;
    }

    // Address Resolution Protocol.
    if (etherType == 0x0806) {
        packet.protocol = "ARP";
        packet.payload_length = frame.size() - offset;
        return true;
    }

    // Identify IPv6 without decoding its headers.
    if (etherType == 0x86DD) {
        packet.protocol = "IPv6";
        packet.payload_length = frame.size() - offset;
        return true;
    }

    // Other Ethernet protocols.
    if (etherType != 0x0800) {
        packet.protocol = "Other";
        packet.payload_length = frame.size() - offset;
        return true;
    }

    // Validate IPv4 header.
    if (frame.size() < offset + 20) {
        return false;
    }

    const uint8_t* ip = frame.data() + offset;

    unsigned int version = ip[0] >> 4;
    size_t ipHeaderLength = (ip[0] & 0x0F) * 4;

    if (
        version != 4 ||
        ipHeaderLength < 20 ||
        frame.size() < offset + ipHeaderLength
    ) {
        return false;
    }

    uint16_t totalLength = read16(ip + 2, false);

    if (totalLength < ipHeaderLength) {
        return false;
    }

    size_t ipEnd = min(
        frame.size(),
        offset + size_t(totalLength)
    );

    packet.ttl = ip[8];

    packet.source_ip = formatIPv4(ip + 12);
    packet.destination_ip = formatIPv4(ip + 16);

    uint8_t protocol = ip[9];

    uint16_t fragment = read16(ip + 6, false);

    size_t transportOffset = offset + ipHeaderLength;

    size_t transportLength = ipEnd - transportOffset;

    switch (protocol) {
        case 6:
            packet.protocol = "TCP";
            break;

        case 17:
            packet.protocol = "UDP";
            break;

        case 1:
            packet.protocol = "ICMP";
            break;

        case 2:
            packet.protocol = "IGMP";
            break;

        default:
            packet.protocol = "Other";
    }

    // Non-initial IPv4 fragments do not contain
    // the original transport header.
    if ((fragment & 0x1FFF) != 0) {
        packet.payload_length = transportLength;
        return true;
    }

    const uint8_t* transport =
        frame.data() + transportOffset;

    if (protocol == 6) {
        // TCP
        if (transportLength < 20) {
            return false;
        }

        size_t tcpHeaderLength =
            (transport[12] >> 4) * 4;

        if (
            tcpHeaderLength < 20 ||
            tcpHeaderLength > transportLength
        ) {
            return false;
        }

        packet.source_port = read16(
            transport, false
        );

        packet.destination_port = read16(
            transport + 2, false
        );

        packet.payload_length =
            transportLength - tcpHeaderLength;

    } else if (protocol == 17) {
        // UDP
        if (transportLength < 8) {
            return false;
        }

        uint16_t udpLength = read16(
            transport + 4, false
        );

        if (udpLength < 8) {
            return false;
        }

        packet.source_port = read16(
            transport, false
        );

        packet.destination_port = read16(
            transport + 2, false
        );

        packet.payload_length =
            min(transportLength, size_t(udpLength)) - 8;

    } else if (protocol == 1) {
        // ICMP
        if (transportLength < 8) {
            return false;
        }

        packet.payload_length = transportLength - 8;

    } else {
        packet.payload_length = transportLength;
    }

    return true;
}

void writeCSV(
    ofstream& output,
    const PacketInfo& packet,
    size_t packetId
) {
    output
        << packetId << ","
        << packet.timestamp_sec << ","
        << packet.timestamp_usec << ","
        << packet.source_mac << ","
        << packet.destination_mac << ","
        << packet.source_ip << ","
        << packet.destination_ip << ","
        << packet.protocol << ","
        << packet.source_port << ","
        << packet.destination_port << ","
        << packet.ttl << ","
        << packet.payload_length << "\n";
}

int main(int argc, char* argv[]) {
    cout << "====================================\n";
    cout << "       NETSENTINEL AI ENGINE        \n";
    cout << "====================================\n";

    if (argc < 2 || argc > 3) {
        cerr << "Usage: packet_analyzer "
             << "<pcap_file> [max_packets]\n";

        return 1;
    }

    try {
        size_t maxPackets = 0;

        if (argc == 3) {
            string argument = argv[2];

            if (
                argument.empty() ||
                argument.find_first_not_of(
                    "0123456789"
                ) != string::npos
            ) {
                throw runtime_error(
                    "Packet limit must be a positive integer."
                );
            }

            unsigned long long limit = stoull(argument);

            if (limit == 0 || limit > SIZE_MAX) {
                throw runtime_error(
                    "Invalid packet limit."
                );
            }

            maxPackets = static_cast<size_t>(limit);
        }

        ifstream input(argv[1], ios::binary);

        if (!input) {
            throw runtime_error(
                "Unable to open PCAP file."
            );
        }

        array<uint8_t, 24> header{};

        if (!input.read(
            reinterpret_cast<char*>(header.data()),
            header.size()
        )) {
            throw runtime_error(
                "Invalid or incomplete PCAP header."
            );
        }

        uint32_t magic = read32(
            header.data(), false
        );

        bool littleEndian = false;
        bool nanoseconds = false;

        switch (magic) {
            case 0xA1B2C3D4:
                break;

            case 0xD4C3B2A1:
                littleEndian = true;
                break;

            case 0xA1B23C4D:
                nanoseconds = true;
                break;

            case 0x4D3CB2A1:
                littleEndian = true;
                nanoseconds = true;
                break;

            default:
                throw runtime_error(
                    "Unsupported capture format. "
                    "Use a classic PCAP file."
                );
        }

        uint16_t majorVersion = read16(
            header.data() + 4,
            littleEndian
        );

        uint16_t minorVersion = read16(
            header.data() + 6,
            littleEndian
        );

        if (majorVersion != 2 || minorVersion != 4) {
            throw runtime_error(
                "Unsupported PCAP version."
            );
        }

        uint32_t snapLength = read32(
            header.data() + 16,
            littleEndian
        );

        uint32_t linkType = read32(
            header.data() + 20,
            littleEndian
        ) & 0xFFFF;

        if (linkType != 1) {
            throw runtime_error(
                "Only Ethernet PCAP captures are supported."
            );
        }

        if (snapLength == 0) {
            throw runtime_error(
                "Invalid capture snapshot length."
            );
        }

        ofstream output("network_traffic.csv");

        if (!output) {
            throw runtime_error(
                "Unable to create CSV report."
            );
        }

        output
            << "packet_id,timestamp_sec,timestamp_usec,"
            << "source_mac,destination_mac,"
            << "source_ip,destination_ip,protocol,"
            << "source_port,destination_port,"
            << "ttl,payload_length\n";

        size_t processed = 0;
        size_t exported = 0;
        size_t skipped = 0;

        constexpr uint32_t MAX_PACKET_SIZE =
            16 * 1024 * 1024;

        array<uint8_t, 16> recordHeader{};

        while (
            maxPackets == 0 ||
            processed < maxPackets
        ) {
            input.read(
                reinterpret_cast<char*>(
                    recordHeader.data()
                ),
                recordHeader.size()
            );

            if (input.gcount() == 0 && input.eof()) {
                break;
            }

            if (
                input.gcount() !=
                static_cast<streamsize>(
                    recordHeader.size()
                )
            ) {
                throw runtime_error(
                    "Incomplete packet record header."
                );
            }

            uint32_t timestampSec = read32(
                recordHeader.data(),
                littleEndian
            );

            uint32_t timestampFraction = read32(
                recordHeader.data() + 4,
                littleEndian
            );

            uint32_t capturedLength = read32(
                recordHeader.data() + 8,
                littleEndian
            );

            uint32_t originalLength = read32(
                recordHeader.data() + 12,
                littleEndian
            );

            if (
                capturedLength > MAX_PACKET_SIZE ||
                capturedLength > snapLength ||
                capturedLength > originalLength
            ) {
                throw runtime_error(
                    "Invalid captured packet length."
                );
            }

            vector<uint8_t> frame(capturedLength);

            if (
                capturedLength > 0 &&
                !input.read(
                    reinterpret_cast<char*>(frame.data()),
                    capturedLength
                )
            ) {
                throw runtime_error(
                    "Incomplete packet data."
                );
            }

            processed++;

            PacketInfo packet;

            packet.timestamp_sec = timestampSec;

            packet.timestamp_usec = nanoseconds
                ? timestampFraction / 1000
                : timestampFraction;

            if (packet.timestamp_usec >= 1000000) {
                skipped++;
                continue;
            }

            if (parsePacket(frame, packet)) {
                writeCSV(output, packet, processed);
                exported++;
            } else {
                skipped++;
            }
        }

        output.close();

        if (!output) {
            throw runtime_error(
                "Failed to save CSV report."
            );
        }

        cout << "\nAnalysis completed successfully!\n";
        cout << "Packets processed: " << processed << "\n";
        cout << "Packets exported:  " << exported << "\n";
        cout << "Packets skipped:   " << skipped << "\n";
        cout << "Report: network_traffic.csv\n";

        return 0;

    } catch (const exception& error) {
        cerr << "\nError: " << error.what() << "\n";
        return 1;
    }
}
