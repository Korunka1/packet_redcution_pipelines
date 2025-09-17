"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Data class for storing statistics of individual reduction methods and the original dataset.
"""

from dataclasses import dataclass, field
from collections import defaultdict
import numpy as np
from constants import MAX_PROTOCOLS

@dataclass
class StatsData:
    # Histograms
    hist_pkt_lengths: np.ndarray = field(default_factory=lambda: np.array([]))
    hist_pkt_lengths_normalized: np.ndarray = field(default_factory=lambda: np.array([]))
    
    hist_pkt_lengths_services: defaultdict = field(default_factory=lambda: defaultdict(lambda: np.array([])))
    hist_pkt_lengths_services_normalized: defaultdict = field(default_factory=lambda: defaultdict(lambda: np.array([])))
    
    hist_services: np.ndarray = field(default_factory=lambda: np.array([]))  
    hist_services_normalized: np.ndarray = field(default_factory=lambda: np.array([]))  
    
    hist_ttl: np.ndarray = field(default_factory=lambda: np.array([]))
    hist_ttl_normalized: np.ndarray = field(default_factory=lambda: np.array([]))
    
    hist_protocols: np.ndarray = np.zeros(MAX_PROTOCOLS)  
    hist_protocols_normalized: np.ndarray = np.zeros(MAX_PROTOCOLS) 
    
    total_packets: int = 0
    total_flows: int = 0
    
    # Unique counts
    unique_protocol_cnt : int = 0
    unique_subnet_src_cnt : int = 0
    unique_subnet_dst_cnt : int = 0
    unique_service_cnt : int = 0
    
    protocols: list = field(default_factory=lambda: list())
    services: list = field(default_factory=lambda: list())
    subnets_src: list = field(default_factory=lambda: list())
    subnets_dst: list = field(default_factory=lambda: list())
    
    protocols_weights: list = field(default_factory=lambda: list())
    services_weights: list = field(default_factory=lambda: list())
    subnets_src_weights: list = field(default_factory=lambda: list())
    subnets_dst_weights: list = field(default_factory=lambda: list())
    
    # Entropies
    protocols_entropy: float = float('inf')
    services_entropy: float = float('inf')
    subnets_src_entropy: float = float('inf')
    subnets_dst_entropy: float = float('inf')
    
    protocols_entropy_weights: float = float('inf')
    services_entropy_weights: float = float('inf')
    subntes_src_weights_entropy: float = float('inf')
    subnets_dst_weights_entropy: float = float('inf')
    
    earliest_timestamp: float = float('inf')
    latest_timestamp: float = float('-inf')
    
    reduction_percentage: float = 0.0
    percentage_flows_preserved: float = float('-inf')
    
   
    
    
    
    
     
    
    
    

