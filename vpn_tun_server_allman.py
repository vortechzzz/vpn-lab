#!/usr/bin/python3
# VPN server: receive tunneled packets on UDP 9090,
# unwrap them and write them into the TUN interface so the kernel routes them on to Host V.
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

SERVER_IP   = "0.0.0.0"   # listen on all interfaces
SERVER_PORT = 9090

# Create and configure the server's TUN interface
tun = os.open("/dev/net/tun", os.O_RDWR)
ifr = struct.pack('16sH', b'allman%d', IFF_TUN | IFF_NO_PI)
ifname_bytes = fcntl.ioctl(tun, TUNSETIFF, ifr)
ifname = ifname_bytes.decode('UTF-8')[:16].strip("\x00")
print("Interface Name: {}".format(ifname))

os.system("ip addr add 192.168.53.1/24 dev {}".format(ifname))
os.system("ip link set dev {} up".format(ifname))
os.system("sysctl net.ipv4.ip_forward=1")   # act as a gateway

# UDP socket bound to port 9090
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind((SERVER_IP, SERVER_PORT))

while True:
    data, (ip, port) = sock.recvfrom(2048)
    pkt = IP(data)
    print("{}:{} --> {}:{}".format(ip, port, SERVER_IP, SERVER_PORT))
    print("   Payload: Inside src and dest: {} --> {}".format(pkt.src, pkt.dst))
    # (real VPN decrypts here)
    # Hand the inner packet to the kernel via the TUN interface
    os.write(tun, data)