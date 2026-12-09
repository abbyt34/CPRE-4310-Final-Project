arp_table = {
    "10.10.1.2": "02:ed:33:92:e3:b3"
}

# Simulate an ARP reply claiming the victim's IP
# belongs to a different MAC address.
ip_address = "10.10.1.2"
mac_address = "02:aa:bb:cc:dd:ee"

print("Testing ARP detection...")

if ip_address in arp_table:
    if arp_table[ip_address] != mac_address:
        print("!!! POSSIBLE ARP SPOOFING DETECTED !!!")
        print("IP address:", ip_address)
        print("Previous MAC:", arp_table[ip_address])
        print("New MAC:", mac_address)
