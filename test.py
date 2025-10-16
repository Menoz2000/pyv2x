import asyncio
import pyshark
from asn1parser import V2xAsnP

PROTO_CHOICES = ["CAM", "DENM"]
PATH_PCAP = "./20250724_test.pcap"

def handle_etsi_packet(pkt) -> bool:
    return 1


def main():
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    cap = pyshark.FileCapture(PATH_PCAP, eventloop=loop)

    for pkt in cap:
        if 'its' in pkt or 'cam' in pkt:
            if handle_etsi_packet(pkt):
                print("Error with packet:\n", pkt)
                return


if __name__ == "__main__":
    main()
    