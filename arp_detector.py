
from scapy.all import sniff, ARP
from datetime import datetime

# Network interface to monitor
INTERFACE = "eth1"

# Trusted IP-to-MAC address mappings
arp_table = {
    "10.10.1.1": "02:6a:45:9f:4b:ca",  # Attacker
    "10.10.1.2": "02:ed:33:92:e3:b3",  # Victim
    "10.10.1.3": "02:0c:5e:c3:d0:7a"   # Server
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

            print(
                f"[{timestamp}] ARP Reply: "
                f"{ip_address} is at {mac_address}"
            )

            # Compare observed MAC against trusted mapping
            if ip_address in arp_table:
                if arp_table[ip_address] != mac_address:
                    print("\n!!! POSSIBLE ARP SPOOFING DETECTED !!!")
                    print(f"IP address: {ip_address}")
                    print(f"Trusted MAC: {arp_table[ip_address]}")
                    print(f"Observed MAC: {mac_address}\n")
                else:
                    print("ARP mapping matches trusted baseline.")

            else:
                print(f"Unknown IP address observed: {ip_address}")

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

    except Exception as error:
        print(f"Error: {error}")

if __name__ == "__main__":
    main()

