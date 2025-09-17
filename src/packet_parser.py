"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Packet parsing.
"""

import dpkt
import pandas as pd

from typing import List
from constants import COMMON_PORTS, DYNAMIC_PORT, NO_PORT, NO_PORT_ICMP
import logging

class PacketParser():
    """
    PacketParser extracts headers from PCAP files and parses IP-level packet information.
    """
    def __init__(self):
        # Will store packet metadata as a DataFrame
        self.packet_headers: pd.DataFrame | None = None
        
    def extract_headers(self, pcap_file: str) -> None:
        """
        Parses a single PCAP file and extracts IP packet header information.

        :param pcap_file (str): Path to a .pcap file

        :raise FileNotFoundError: If the pcap file cannot be opened.
        """
        headers_list = []
        pkt_cnt = 0
        
        try:
            with open(pcap_file, 'rb') as f:
                pcap_reader = dpkt.pcap.Reader(f)

                for timestamp, pkt in pcap_reader:
                    eth = dpkt.ethernet.Ethernet(pkt)
                    
                    # Only process IP or IPv6 packets
                    if isinstance(eth.data, dpkt.ip.IP) or isinstance(eth.data, dpkt.ip6.IP6):
                        dport, sport, service, tcp_flag = NO_PORT, NO_PORT, NO_PORT, None
                        
                        ip = eth.data
                        ttl_or_hoplimit = ip.ttl if isinstance(ip, dpkt.ip.IP) else ip.hlim
                        protocol = type(ip.data).__name__
                        
                        if isinstance(ip.data, dpkt.tcp.TCP): 
                            transport = ip.data
                            dport = transport.dport
                            service = transport.dport if (transport.dport <= 1023 or transport.dport in COMMON_PORTS) else DYNAMIC_PORT
                            sport = transport.sport
                            
                            flags = transport.flags
                            flag_list = []
                            if flags & dpkt.tcp.TH_SYN:
                                flag_list.append("SYN")
                            if flags & dpkt.tcp.TH_FIN:
                                flag_list.append("FIN")
                            if flag_list:
                                tcp_flag = "|".join(flag_list)
                            
                        elif isinstance(ip.data, dpkt.udp.UDP):
                            transport = ip.data
                            dport = transport.dport
                            service = transport.dport if (transport.dport <= 1023 or transport.dport in COMMON_PORTS) else DYNAMIC_PORT
                            sport = transport.sport
                            
                        elif isinstance(ip.data, (dpkt.icmp.ICMP, dpkt.icmp6.ICMP6)):
                            service = NO_PORT_ICMP

                        headers_list.append((pkt_cnt, ip.src, ip.dst, len(ip), sport, dport, protocol, service, timestamp, ttl_or_hoplimit, tcp_flag))  # IP src, dst, protokol, délka
                        
                    pkt_cnt += 1
        except FileNotFoundError as e:
            raise FileNotFoundError(f"[ERROR] Failed to open pcap file: {pcap_file}") from e

        # Convert to DataFrame
        columns = ["pkt_id", "ip_src", "ip_dst", "length", "sport", "dport", "proto", "service", "timestamp", "ttl", "tcp_flag"]
        self.packet_headers = pd.DataFrame(headers_list, columns=columns)
        
        if self.packet_headers.empty:
            raise ValueError(f"[ERROR] No valid IP packets found in file: {pcap_file}")

    def extract_headers_all(self, pcap_files: List[str]) -> None:
        """
        Parses multiple PCAP files and combines packet header information.

        :param pcap_files (List[str]): List of paths to .pcap files

        :raise ValueError: If no headers are extracted from any file.
        """
        headers_list = []
        pkt_cnt = 0
        
        for pcap_file in pcap_files:
            try:
                with open(pcap_file, 'rb') as f:
                    pcap_reader = dpkt.pcap.Reader(f)

                    for timestamp, pkt in pcap_reader:
                        eth = dpkt.ethernet.Ethernet(pkt)
                        
                        if isinstance(eth.data, dpkt.ip.IP) or isinstance(eth.data, dpkt.ip6.IP6):
                            dport, sport, service, tcp_flag = NO_PORT, NO_PORT, NO_PORT, None
                            
                            ip = eth.data
                            ttl_or_hoplimit = ip.ttl if isinstance(ip, dpkt.ip.IP) else ip.hlim
                            protocol = type(ip.data).__name__
                            
                            if isinstance(ip.data, dpkt.tcp.TCP): 
                                transport = ip.data
                                dport = transport.dport
                                service = transport.dport if (transport.dport <= 1023 or transport.dport in COMMON_PORTS) else DYNAMIC_PORT
                                sport = transport.sport
                                
                                flags = transport.flags
                                flag_list = []
                                if flags & dpkt.tcp.TH_SYN:
                                    flag_list.append("SYN")
                                if flags & dpkt.tcp.TH_FIN:
                                    flag_list.append("FIN")
                                if flag_list:
                                    tcp_flag = "|".join(flag_list)
                                
                            elif isinstance(ip.data, dpkt.udp.UDP):
                                transport = ip.data
                                dport = transport.dport
                                service = transport.dport if (transport.dport <= 1023 or transport.dport in COMMON_PORTS) else DYNAMIC_PORT
                                sport = transport.sport
                                
                            elif isinstance(ip.data, (dpkt.icmp.ICMP, dpkt.icmp6.ICMP6)):
                                service = NO_PORT_ICMP

                            headers_list.append((pkt_cnt, ip.src, ip.dst, len(ip), sport, dport, protocol, service, timestamp, ttl_or_hoplimit, tcp_flag))  # IP src, dst, protokol, délka
                            
                        pkt_cnt += 1
            except FileNotFoundError:
                logging.warning(f"[WARNING] File not found: {pcap_file} — Skipping.")

        # Convert to DataFrame
        columns = ["pkt_id", "ip_src", "ip_dst", "length", "sport", "dport", "proto", "service", "timestamp", "ttl", "tcp_flag"]
        self.packet_headers = pd.DataFrame(headers_list, columns=columns)
        
        if self.packet_headers.empty:
            raise ValueError("[ERROR] No valid IP packets found in provided PCAP files.")
        
    def count_ip_packets(self, pcap_files: List[str]) -> int:
        """
        Counts all IP (IPv4 and IPv6) packets across multiple PCAP files.

        Args:
            pcap_files (List[str]): List of .pcap file paths

        Returns:
            int: Total count of IP packets
        """
        ip_pkt_cnt = 0
        for file in pcap_files:
            try:
                with open(file, 'rb') as f:
                    pcap_reader = dpkt.pcap.Reader(f)

                    for _, pkt in pcap_reader:
                        eth = dpkt.ethernet.Ethernet(pkt)
                        if isinstance(eth.data, (dpkt.ip.IP, dpkt.ip6.IP6)):
                            ip_pkt_cnt += 1

            except FileNotFoundError:
                logging.warning(f"[WARNING] Could not open file: {file} — Skipping.")
                  
        return ip_pkt_cnt
            
        
        
        
        

        
       


    
    