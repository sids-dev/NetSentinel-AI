
import struct
import socket
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "samples" / "sample_traffic.pcap"

OUTPUT.parent.mkdir(parents=True, exist_ok=True)


def create_packet(index):
    source_ip = socket.inet_aton(
        f"192.0.2.{index % 20 + 1}"
    )

    destination_ip = socket.inet_aton(
        "198.51.100.10"
    )

    ethernet = bytes.fromhex(
        "0200000000020200000000010800"
    )

    payload = b"NetSentinel synthetic test"

    source_port = 10000 + index

    if index % 3 == 0:
        protocol = 17
        destination_port = 53

        transport = struct.pack(
            "!HHHH",
            source_port,
            destination_port,
            8 + len(payload),
            0
        )
    else:
        protocol = 6
        destination_port = 443

        transport = struct.pack(
            "!HHIIBBHHH",
            source_port,
            destination_port,
            index,
            0,
            0x50,
            0x18,
            8192,
            0,
            0
        )

    total_length = 20 + len(transport) + len(payload)

    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_length,
        index,
        0,
        64,
        protocol,
        0,
        source_ip,
        destination_ip
    )

    return ethernet + ip_header + transport + payload


with OUTPUT.open("wb") as file:
    file.write(
        struct.pack(
            "<IHHIIII",
            0xA1B2C3D4,
            2,
            4,
            0,
            0,
            65535,
            1
        )
    )

    for index in range(100):
        packet = create_packet(index)

        file.write(
            struct.pack(
                "<IIII",
                1700000000 + index,
                0,
                len(packet),
                len(packet)
            )
        )

        file.write(packet)

print("Synthetic PCAP generated successfully!")
print(f"File: {OUTPUT}")
print("Total packets: 100")
print("TCP packets: 66")
print("UDP packets: 34")
