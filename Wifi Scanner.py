from scapy.all import ARP, Ether, srp
import nmap
import time
import pyfiglet  # Importing the pyfiglet module

# Banner and Description
def display_banner():
    title = pyfiglet.figlet_format("WIFISCAA", font="slant")  # Use a large font
    print(title)  # Print the large title
    print("="*50)
    print("Author: Ashraf Musharif")
    print("Description: This tool scans the local network for connected devices.")
    print("Disclaimer: Use responsibly and for ethical purposes only!")
    print("="*50 + "\n")

def scan_network(ip_range):
    print(f"[*] Scanning network: {ip_range}\n")

    # Step 1: Basic ARP Scan
    arp = ARP(pdst=ip_range)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether / arp
    result = srp(packet, timeout=2, verbose=0)[0]

    # Step 2: Initialize Nmap
    nm = nmap.PortScanner()

    devices = []
    for _, received in result:
        ip = received.psrc
        mac = received.hwsrc

        try:
            nm.scan(ip, arguments='-O')  # OS detection
            host_info = nm[ip]

            hostname = host_info.hostname() or "Unknown"
            os = host_info['osmatch'][0]['name'] if host_info.get('osmatch') else "Unknown"
            vendor = host_info['addresses'].get('mac') and host_info['vendor'].get(mac.upper(), "Unknown Vendor")
        except Exception as e:
            hostname = "Unknown"
            os = "Unknown"
            vendor = "Unknown Vendor"

        devices.append({
            'IP': ip,
            'MAC': mac,
            'Hostname': hostname,
            'Vendor': vendor,
            'OS': os
        })

    # Output results
    print("IP Address\tMAC Address\t\tHostname\t\tVendor\t\t\tOS")
    for dev in devices:
        print(f"{dev['IP']}\t{dev['MAC']}\t{dev['Hostname'][:15]:<16}\t{dev['Vendor'][:20]:<20}\t{dev['OS'][:25]}")

if _name_ == "_main_":
    display_banner()  # Show the large banner
    
    # Ask for user input for IP range
    target_range = input("Enter the IP range to scan (e.g., 192.168.195.0/24): ").strip()
    
    # Validate input for a simple range format
    if not target_range:
        print("Invalid input. Please provide a valid IP range.")
    else:
        scan_network(target_range)  # Start the scan with the given range