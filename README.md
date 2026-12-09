# CPRE-4310-Final-Project

## File Directory
### arp_spoof_demo.py
This file serves as the runable file we use to mimic the spoofing of the ARP addresses. It takes both the victim and the server's ARP addresses and spoofs them to the attackers MAC address. 

### arp_detector.py
This file is our simply Python ARP detector that can run in the background, logging correct traffic as pre-defined in the file or by detecting abnormal activity when it is spoofed.

### arp_demo.pcap
This pcap file was captured during the initial stages of setting the demo up.

### test_detector.py
This file was used as a test subject for our detector to make sure it gathered and detected the right information

### pcap files.zip 
This folder contains two pcap files, one is to verify we have DNS queries and requests and the other captures the HTML requests during spoofing in plaintext.
