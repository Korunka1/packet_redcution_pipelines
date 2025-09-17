"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Reduction class.
"""

import numpy as np
import pandas as pd

from collections import defaultdict, deque

from reduction_algorithms.base_reduction import BaseReduction
from reduction_algorithms.packet_reduction.packet_reduction import PacketReduction

class ServiceBasedReduction(PacketReduction):
    """
    Performs packet reduction using port-based sampling strategy.
    Sampling probabilities are determined per service and adjusted
    according to target packet counts and deduplicated service ratios.
    """
    def __init__(self, r_pcap_file_path, weights_file_path, stats, min_service_repr, low_sampling_prob, target_sampled_cnt):
        """
        Initializes PortBasedReduction with required paths and parameters.

        :param stats -- Statistics object used for tracking and service ratios.
        :param r_pcap_file_path -- Path to the reduced pcap file.
        :param weights_file_path -- Path to the weights file for the reduced data.
        :param min_service_repr -- Minimum representation for services in dataset as percentage in order to be sampled with standard probability.
        :param low_sampling_prob -- Probability of sampling services whose representation is under min_service_repr.
        :param target_sampled_cnt -- Target number of packets to sample.
        """
        super().__init__(stats)
        BaseReduction.__init__(self, weights_file_path, r_pcap_file_path)

        self.service_sampling_probs = defaultdict(int)
        self.min_service_repr = min_service_repr / 100 # Convert percentage to fraction
        self.low_sampling_prob = low_sampling_prob
        self.target_sampled_cnt = target_sampled_cnt
        self.weights_to_add = {}

    def _count_service_sampling_probability(self) -> None:
        """
        Calculates the sampling probability for each service.
        Services under the representation threshold get a fixed low probability,
        while others are proportionally calculated based on availability.
        """
        self.service_sampling_probs = defaultdict(int)
        
        if not isinstance(PacketReduction.shared_dedupl_pkts, pd.DataFrame):
            raise ValueError("Deduplicated packets (shared_dedupl_pkts) must be a valid DataFrame.")

        unique_pkts_cnt = PacketReduction.shared_dedupl_pkts.shape[0]
        
        if self.target_sampled_cnt > 0:  
            for service, ratio in PacketReduction.stats.service_ratios.items():
                if ratio == 0.0:
                    continue
                
                if ratio < self.min_service_repr:
                    # Underrepresented service: assign fixed low probability
                    self.service_sampling_probs[service] = self.low_sampling_prob
                   
                else:    
                    # Calculate dynamic probability for well-represented services
                    target_sampled = round(self.target_sampled_cnt * ratio)
                    available_pkts = unique_pkts_cnt * PacketReduction.service_ratios_deduplicated[service]
                    if available_pkts > 0:
                        self.service_sampling_probs[service] = target_sampled / available_pkts
                    else:
                        self.service_sampling_probs[service] = 0.0
                    
      
    def _sample_packets(self) -> pd.DataFrame:
        """
        Randomly samples deduplicated packets based on service-specific probabilities.

        :return: DataFrame of sampled packets.
        """
        if PacketReduction.shared_dedupl_pkts is None:
            raise ValueError("shared_dedupl_pkts is None. Cannot perform sampling.")
        
        random_numbers = np.random.rand(len(PacketReduction.shared_dedupl_pkts))

        # Map each row's service to its sampling probability
        service_probabilities = PacketReduction.shared_dedupl_pkts['service'].map(self.service_sampling_probs).fillna(0)
        # Compare random values to sampling probabilities to select rows
        sampled_mask = random_numbers < service_probabilities

        # Filter and return sampled packets
        sampled_df = PacketReduction.shared_dedupl_pkts[sampled_mask]
        return sampled_df.sort_values(by='pkt_id').set_index('pkt_id')
                
    def _calculate_and_add_weights(self, sampled_df: pd.DataFrame) -> None:
        """
        Calculate weights of sampled packets based on original vs sampled packet counts.

        :param sampled_df: DataFrame containing sampled packets.
        """
        total_weight_by_service = sampled_df.groupby('service')['weight'].sum()
        total_sampled_by_service = sampled_df.groupby('service').size()
        
        sampled_cnt = len(sampled_df)
        if sampled_cnt == 0:
            self.weights_to_add = {}
        else:
            for service in total_weight_by_service.index:
                total_weight = total_weight_by_service[service]
                total_sampled = total_sampled_by_service.get(service, 0)  
               
                expected_weight = PacketReduction.num_pkts * PacketReduction.stats.service_ratios.get(service, 0)
                additional_weight = round((expected_weight - total_weight) / total_sampled) if total_sampled > 0 else 0
                
                self.weights_to_add[service] = additional_weight
                
        # Add the calculated additional weights to each packet based on its service        
        sampled_df.loc[:, 'weight'] += sampled_df['service'].map(self.weights_to_add).fillna(0)
    
    def _get_sampled_ids(self, sampled_df: pd.DataFrame) -> None:
        """
        Stores sampled packet IDs and weights for downstream processing.

        :param sampled_df: DataFrame containing sampled packets.
        """
        self.sampled_pkt_ids = deque(sampled_df.index) 
        self.sampled_pkt_weights = deque(sampled_df.weight)
        
        self.pkt_id_to_sample = self.sampled_pkt_ids.popleft()
        self.pkt_weight = self.sampled_pkt_weights.popleft()
        
    def process_pkt_headers(self, pkt_headers):
        """
        Process the packet headers to perform packet reduction and assign weights.
        
        :param pkt_headers -- DataFrame containing the packet headers to process.
        
        :return: pd.DataFrame -- The resulting DataFrame with the sampled and weighted packets.
        """
        if not isinstance(pkt_headers, pd.DataFrame):
            raise TypeError("pkt_headers must be a pandas DataFrame.")
        
        if PacketReduction.shared_dedupl_pkts is None:
            PacketReduction.deduplicate(pkt_headers)
            
        self._count_service_sampling_probability()
        sampled_df = self._sample_packets()
        
        if sampled_df.shape[0] == 0:
            return pd.DataFrame()
        
        self._calculate_and_add_weights(sampled_df)
        self._get_sampled_ids(sampled_df)
        
        return sampled_df
        