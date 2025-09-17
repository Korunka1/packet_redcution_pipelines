"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Base packet reduction class.
"""

import numpy as np
import pandas as pd

from abc import abstractmethod

from constants import DYNAMIC_PORT, COMMON_PORTS, NO_PORT
from reduction_algorithms.base_reduction import BaseReduction

class PacketReduction(BaseReduction):
    """
    Handles packet-level deduplication and tracks deduplicated packet statistics.
    """
    stats = None
    shared_dedupl_pkts = None
    service_ratios_deduplicated = None
    num_pkts = None
    
    def __init__(self, stats=None):
        """
        Initialize PacketReduction with optional statistics.

        :param stats: An optional statistics object used for service ratio calculation.
        """
        if stats is not None:
            PacketReduction.stats = stats
        elif PacketReduction.stats is None:
            PacketReduction.stats = stats
            
        PacketReduction.shared_dedupl_pkts = None
        
        if PacketReduction.service_ratios_deduplicated is None:
            PacketReduction.service_ratios_deduplicated = {}
            
        if PacketReduction.num_pkts is None:
            PacketReduction.num_pkts = 0
        
    @classmethod
    def deduplicate(cls, pkt_headers: pd.DataFrame) -> None:
        """
        Deduplicates packet headers based on specific characteristics and stores
        the deduplicated packets. It also calculates per-service ratios.

        :param pkt_headers: DataFrame containing packet header data.
        
        :raise TypeError: If input is not a pandas DataFrame.
        :raise ValueError: If required columns are missing.
        """
        if not isinstance(pkt_headers, pd.DataFrame):
            raise TypeError("Expected a pandas DataFrame for pkt_headers.")
        
        required_cols = {"ip_src", "ip_dst", "sport", "dport", "length", "pkt_id", "proto", "service", "ttl", "timestamp", "tcp_flag"}
        if not required_cols.issubset(pkt_headers.columns):
            missing = required_cols - set(pkt_headers.columns)
            raise ValueError(f"Missing required columns in packet headers: {missing}")
        
        df = pkt_headers.copy()
      
        # Group dynamic ports under DYNAMIC_PORT
        df["dport_mapped"] = np.where(
            (df["dport"] > 1023) & (~df["dport"].isin(COMMON_PORTS)) & (df["dport"] != NO_PORT), 
            DYNAMIC_PORT,  
            df["dport"]
        ).astype(np.uint16) 
        
        # Deduplicate based on a subset of packet headers
        PacketReduction.shared_dedupl_pkts = df.groupby(["ip_src", "ip_dst", "sport", "dport_mapped", "length"], as_index=False).agg(
            pkt_id=('pkt_id', 'first'),   
            proto=('proto', 'first'),     
            service=('service', 'first'),
            weight=('pkt_id', 'size'),      # Count how many duplicates were aggregated
            ttl=('ttl', 'first'),
            timestamp=('timestamp', 'first'),
            tcp_flag=('tcp_flag', 'first'), 
            dport=('dport', 'first')
        )
        
        # Drop temporary mapped port column
        PacketReduction.shared_dedupl_pkts.drop(columns=["dport_mapped"], inplace=True)
        
        # Update deduplicated service distribution
        if PacketReduction.stats is not None:
            PacketReduction.service_ratios_deduplicated = PacketReduction.stats.get_service_ratios_(PacketReduction.shared_dedupl_pkts)
        
    @abstractmethod
    def process_pkt_headers(self, pkt_headers: pd.DataFrame) -> pd.DataFrame:
        """
        Abstract method to be implemented by subclasses for processing packet headers.

        :param pkt_headers: DataFrame containing packet header data.
        """
        pass