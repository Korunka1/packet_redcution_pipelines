"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Factory for creating reduction classes.
"""

import os
import pandas as pd

from typing import Dict, List, Optional, Any

from reduction_algorithms.packet_reduction.uniform_reduction import UniformReduction
from reduction_algorithms.packet_reduction.subnet_based_reduction import SubnetBasedReduction 
from reduction_algorithms.packet_reduction.service_based_reduction import ServiceBasedReduction
from reduction_algorithms.flow_reduction.active_ips_reduction import ActiveIPsReduction
from reduction_algorithms.flow_reduction.cluster_reduction import ClusterReduction

class ReductionFactory:
    """
    Factory class responsible for creating instances of different packet/flow reduction strategies.

    Based on provided parameters and selected reduction types, this class prepares and configures
    appropriate reduction objects.
    """
    def __init__(self,stats: Any, pkt_headers: Optional[pd.DataFrame], weights_dir: str, reduced_dir: str, target_pkts: int,
            min_repr: int = 0, low_sampling_prob: float = 0, file_index: Optional[int] = None):
        """
        Initialize the ReductionFactory with shared configuration for all reduction strategies.

        :param stats: Statistics class object.
        :param pkt_headers: DataFrame with parsed packet headers (used by subnet-based reduction).
        :param weights_dir: Directory where weight CSV files will be stored.
        :param reduced_dir: Directory where reduced PCAP files will be saved.
        :param target_pkts: Target number of packets to retain after reduction.
        :param min_repr: Percentage ratio treshold of service/cluster.
        :param low_sampling_prob: Probability for sampling low represented services/cluster with diffent probability.
        :param file_index: Optional index to include in filenames (useful for batch processing).
        """
        self.stats = stats
        self.pkt_headers = pkt_headers
        self.weights_dir = weights_dir
        self.reduced_dir = reduced_dir
        self.target_pkts = target_pkts
        self.min_repr = min_repr
        self.low_sampling_prob = low_sampling_prob
        self.file_index = file_index
        
    def create(self, red_types: List[str]) -> Dict[str, Any]:
        """
        Create instances of specified reduction strategies.

        :param red_types: List of identifiers of reduction types to instantiate.
                          Valid values: 'uniform', 'services', 'subnets', 'ips', 'clusters'.
        :return: Dictionary of initialized reduction instances.
        """
        instances = {}
        
        def get_min_repr_value(index: int) -> float:
            if isinstance(self.min_repr, list):
                if index < len(self.min_repr):
                    return self.min_repr[index]
                else:
                    raise ValueError(f"min_repr expects {len(red_types)} values, got fewer.")
            return self.min_repr

        for i, red_type in enumerate(red_types):
            path = self._make_path(red_type)
            min_repr_value = get_min_repr_value(i)

            if red_type == 'uniform':
                instances['uniform'] = UniformReduction(
                    path['pcap'], path['weights'], self.stats, self.target_pkts
                )

            elif red_type == 'services':
                instances['services'] = ServiceBasedReduction(
                    path['pcap'], path['weights'], self.stats,
                    min_repr_value, self.low_sampling_prob, self.target_pkts
                )

            elif red_type == 'subnets':
                instances['subnets'] = SubnetBasedReduction(
                    path['pcap'], path['weights'], self.stats,
                    min_repr_value, self.low_sampling_prob, self.target_pkts, self.pkt_headers
                )

            elif red_type == 'ips':
                instances['ips'] = ActiveIPsReduction(
                    self.stats, path['pcap'], path['weights'],
                    min_repr_value, self.low_sampling_prob, self.target_pkts
                )

            elif red_type == 'clusters':
                instances['clusters'] = ClusterReduction(
                    self.stats, path['pcap'], path['weights'],
                    min_repr_value, self.low_sampling_prob, self.target_pkts
                )
   
        return instances
    
    def _make_path(self, red_type: str) -> Dict[str, str]:
        """Helper to build file paths and create directories."""
        red_dir = os.path.join(self.reduced_dir, red_type) if self.file_index is not None else self.reduced_dir
        os.makedirs(red_dir, exist_ok=True)
  
        file_suffix = f'pcap{self.file_index}.pcap' if self.file_index is not None else f'{red_type}.pcap'
        weight_file = f'packet_weights_{red_type}.csv'

        return {
            'pcap': os.path.join(red_dir, file_suffix),
            'weights': os.path.join(self.weights_dir, weight_file)
        }
        
