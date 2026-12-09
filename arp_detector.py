from scapy.all import sniff, ARP
from datetime import datetime

INTERFACE = "eth1"

# Stores the MAC address first observed for each IP address
arp_table = {
    "10.10.1.1": "02:6a:45:9f:4b:ca",
    "10.10.1.2": "02:ed:33:92:e3:b3",
    "10.10.1.3": "02:0c:5e:c3:d0:7a"
}

def process_packet(packet):
    if ARP in packet:
        arp = packet[ARP]

        # Only inspect ARP replies
        if arp.op == 2:
            ip_address = arp.psrc
            mac_address = arp.hwsrc.lower()

            timestamp = datetime.now().strftime("%H:%M:%S")

            if ip_address == "0.0.0.0":
                return

            print(f"[{timestamp}] ARP Reply: {ip_address} is at {mac_address}")

            if ip_address in arp_table:
                if arp_table[ip_address] != mac_address:
                    print("\n!!! POSSIBLE ARP SPOOFING DETECTED !!!")
                    print(f"IP address: {ip_address}")
                    print(f"Previous MAC: {arp_table[ip_address]}")
                    print(f"New MAC: {mac_address}\n")
            else:
                print(f"Learning new ARP mapping: {ip_address}")

            arp_table[ip_address] = mac_address

def main():
    print("Starting ARP Spoofing Detector...")
    print(f"Monitoring interface: {INTERFACE}")
    print("Press CTRL+C to stop.\n")

    try:
        sniff(
            iface=INTERFACE,
            filter="arp",
            prn=process_packet,
            store=False
        )
    except KeyboardInterrupt:
        print("\nARP detector stopped.")

if __name__ == "__main__":
    main()
