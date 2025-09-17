"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Class to handle entropy-related statictics.
"""

import numpy as np
from scipy.stats import entropy
from typing import Union
import pandas as pd

class EntropyCalculator:
    """
    A utility class for calculating entropy and unique counts from network packet statistics.
    """
    def __init__(self, stats):
        """
        Initialize the calculator with a statistics object.

        :param stats: A dictionary-like object of StatsData to store statistics about various reduction types.
        """
        self.stats = stats
        
    def _calculate_entropy(self, counts: np.ndarray) -> float:
        """
        Calculate the Shannon entropy from an array of counts.

        :param counts (np.ndarray): Array of value counts.

        :return float: Shannon entropy (in bits).
        """
        
        # Spočítat pravděpodobnosti
        probabilities = counts / np.sum(counts)
        
        # Vypočítat Shannonovu entropii
        return entropy(probabilities, base=2) #bits
    
    def get_unique_cnts_and_entropy(self, type: str) -> None:
        """
        Compute entropy and unique value counts for various features in the given type dataset.

        :param type (str): Key to select data from the stats dictionary.
        """
        protocols = np.array(self.stats[type].protocols)
        services = np.array(self.stats[type].services)
        subnets_src = np.array(self.stats[type].subnets_src)
        subnets_dst = np.array(self.stats[type].subnets_dst)
        
        protocols_weights = np.array(self.stats[type].protocols_weights)
        services_weights = np.array(self.stats[type].services_weights)
        subnets_src_weights = np.array(self.stats[type].subnets_src_weights)
        subnets_dst_weights = np.array(self.stats[type].subnets_dst_weights)
        
        # Protocols
        unique_protocols, counts = np.unique(protocols, return_counts=True)
        self.stats[type].unique_protocol_cnt = len(unique_protocols)
        self.stats[type].protocols_entropy = self._calculate_entropy(counts)
        
        # Services
        unique_services, counts = np.unique(services, return_counts=True)
        self.stats[type].unique_service_cnt = len(unique_services)
        self.stats[type].services_entropy = self._calculate_entropy(counts)
        
        # Source Subnets 
        unique_subnets_src, counts = np.unique(subnets_src, return_counts=True)
        self.stats[type].unique_subnet_src_cnt = len(unique_subnets_src)
        self.stats[type].subnets_src_entropy = self._calculate_entropy(counts)
        
        # Destination Subnets
        unique_subnets_dst, counts = np.unique(subnets_dst, return_counts=True)
        self.stats[type].unique_subnet_dst_cnt = len(unique_subnets_dst)
        self.stats[type].subnets_dst_entropy = self._calculate_entropy(counts)

        # Weighted Subnets
        if len(subnets_src_weights) > 0:
            unique_subnets_src, counts = np.unique(subnets_src_weights, return_counts=True)
            self.stats[type].subntes_src_weights_entropy = self._calculate_entropy(counts)
        
        if len(subnets_dst_weights) > 0:
            unique_subnets_dst, counts = np.unique(subnets_dst_weights, return_counts=True)
            self.stats[type].subnets_dst_weights_entropy = self._calculate_entropy(counts)
        
        if len(protocols_weights) > 0:
            _, counts = np.unique(protocols_weights, return_counts=True)
            self.stats[type].protocols_entropy_weights = self._calculate_entropy(counts)
            
        if len(services_weights) > 0:
            _, counts = np.unique(services_weights, return_counts=True)
            self.stats[type].services_entropy_weights = self._calculate_entropy(counts)
            
    def update_lists(self, pkt_headers: pd.DataFrame, type: str) -> None:
        """
        Update internal statistics from a given packet header DataFrame.

        :param pkt_headers (pd.DataFrame): Input DataFrame containing packet-level data.
        :param (str): Key to select the relevant structure from stats.
        """
        if not isinstance(pkt_headers, pd.DataFrame) or "proto" not in pkt_headers.columns or "service" not in pkt_headers.columns:
            return 
        
        self.stats[type].protocols.extend(pkt_headers["proto"].values)
        self.stats[type].services.extend(pkt_headers["service"].values)
        
        if "weight" in pkt_headers.columns:
            repeated_proto =  np.repeat(pkt_headers["proto"].values, pkt_headers["weight"].astype(int).values)
            self.stats[type].protocols_weights.extend(repeated_proto)
            
            repeated_services =  np.repeat(pkt_headers["service"].values, pkt_headers["weight"].astype(int).values)
            self.stats[type].services_weights.extend(repeated_services)

        # Process source subnets       
        df = self._create_subnets(pkt_headers, "ip_src")
        self.stats[type].subnets_src.extend(df["subnet"].values)
        
        if "weight" in df.columns:
            repeated_subnets = np.repeat(df["subnet"].values, df["weight"].astype(int).values)
            self.stats[type].subnets_src_weights.extend(repeated_subnets)
        
        # Process destination subnets
        df = self._create_subnets(pkt_headers, "ip_dst")
        self.stats[type].subnets_dst.extend(df["subnet"].values)
        
        if "weight" in df.columns:
            repeated_subnets = np.repeat(df["subnet"].values, df["weight"].astype(int).values)
            self.stats[type].subnets_dst_weights.extend(repeated_subnets)

    
    def _create_subnets(self, pkt_headers: pd.DataFrame, column: str) -> Union[pd.DataFrame, None]:
        """
        Extract subnet information from IP addresses in the given column.

        :param pkt_headers (pd.DataFrame): DataFrame with packet headers.
        :param column (str): Column name containing the IP address bytes.

        :return pd.DataFrame: A DataFrame with a new 'subnet' column.
        """
        df = pd.DataFrame(pkt_headers)
        
        if df.shape[0] == 0:
            return
        
        # Keep only necessary columns
        if "weight" not in pkt_headers.columns:
            df = df[[column]]
        else:
            df = df[[column, "weight"]]
            
        ip_src_np = np.array(df[column].tolist(), dtype=object) 
        subnets = np.empty_like(ip_src_np, dtype=object)

        # Determine IP version (IPv4 or IPv6)
        ip_lengths = np.vectorize(len)(ip_src_np)  
        is_ipv4 = ip_lengths == 4 
        is_ipv6 = ip_lengths == 16  
    
        # Subnet extraction
        subnets[is_ipv4] = [ip[:3] + b'\x00' for ip in ip_src_np[is_ipv4]]
        subnets[is_ipv6] = [ip[:8] + b'\x00' * 8 for ip in ip_src_np[is_ipv6]]

        subnets = np.vectorize(lambda x: x.hex() if isinstance(x, bytes) else None)(subnets)
        df['subnet'] = subnets
        
        return df