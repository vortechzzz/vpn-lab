#!/usr/bin/python3
# Host U: read packets from TUN, wrap them in UDP and send them to VPN server
#
import fcntl
import struct
import os
import socket
from scapy.all import *

TUNSETIFF = 0x400454ca
IFF_TUN   = 0x0001
IFF_TAP   = 0x0002
IFF_NO_PI = 0x1000

SERVER_IP   = "10.0.2.5"   # <-- this is the SERVER's NAT Network IP (enp0s3), NOT a 192.168.60.x address
SERVER_PORT = 9090

# Create the TUN interface
tun = os.open("/dev/net/tun", os.O_RDWR)
ifr = struct.pack('16sH', b'allman%d', IFF_TUN | IFF_NO_PI)
ifname_bytes = fcntl.ioctl(tun, TUNSETIFF, ifr)
ifname = ifname_bytes.decode('UTF-8')[:16].strip("\x00")
print("Interface Name: {}".format(ifname))

# Configure the interface
os.system("ip addr add 192.168.53.99/24 dev {}".format(ifname))
os.system("ip link set dev {} up".format(ifname))

# Route the private network through the tun device
os.system("ip route add 192.168.60.0/24 dev {}".format(ifname))

# Create UDP socket
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

while True:
    # Get a packet from the tun interface
    packet = os.read(tun, 2048)
    if packet:
        pkt = IP(packet)
        print("Tunneling: {} --> {}".format(pkt.src, pkt.dst))
        # (real VPN encrypts here)
        # Send the packet via the tunnel
        sock.sendto(packet, (SERVER_IP, SERVER_PORT))