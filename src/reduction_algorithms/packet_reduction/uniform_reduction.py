"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Reduction class.
"""

from collections import deque
import pandas as pd
import numpy as np

from reduction_algorithms.packet_reduction.packet_reduction import PacketReduction
from reduction_algorithms.base_reduction import BaseReduction

class UniformReduction(PacketReduction):
    """
    Performs packet reduction using uniform sampling strategy.
    Sampling probability is determined based on target packet counts and deduplicated packet count.
    """
    def __init__(self, r_pcap_file_path: str, weights_file_path: str, stats: dict, target_sampled_cnt: int):
        """
        Initialize the UniformReduction object.

        :param r_pcap_file_path: Path to reduced PCAP file.
        :param weights_file_path: Path to file containing weights.
        :param stats: Dictionary with traffic statistics.
        :param target_sampled_cnt: Number of packets to sample uniformly.
        """
        super().__init__(stats)
        BaseReduction.__init__(self, weights_file_path, r_pcap_file_path)
        
        self.weights_to_add = 0
        self.target_sampled_cnt = target_sampled_cnt
     
    def _perform_sampling(self) -> pd.DataFrame:
        """
        Perform uniform sampling on the deduplicated packets.

        :return: DataFrame with sampled packets.
        """
        if PacketReduction.shared_dedupl_pkts is None or PacketReduction.shared_dedupl_pkts.empty:
            raise ValueError("No deduplicated packets available for sampling.")
        
        unique_pkts_cnt = PacketReduction.shared_dedupl_pkts.shape[0]
        
        # Calculate uniform sampling probability
        sampling_prob = self.target_sampled_cnt / unique_pkts_cnt if unique_pkts_cnt > 0 else 1.0
        
        # Generate random numbers and select packets with a probability < sampling_prob
        random_numbers = np.random.rand(len(PacketReduction.shared_dedupl_pkts))
        sampled_mask = random_numbers < sampling_prob
        
        return PacketReduction.shared_dedupl_pkts[sampled_mask]
    
    def _assign_weights(self, sampled_df: pd.DataFrame) -> pd.DataFrame:
        """
        Adjust the weights of the sampled packets so that the total weight equals the original count.

        :param sampled_df: Sampled DataFrame.
        :return: DataFrame with updated weights.
        """
        if sampled_df.empty:
            raise ValueError("Sampled DataFrame is empty. Cannot assign weights.")
        
        total_weight_of_sampled = sampled_df['weight'].sum() 
        sampled_df = sampled_df.sort_values(by='pkt_id').set_index('pkt_id')
        
        # If we have sampled packets, calculate the weight adjustment
        sampled_cnt = len(sampled_df)
        if sampled_cnt == 0:
            weight_to_add = 0
        else:
            weight_to_add = round(( PacketReduction.num_pkts - total_weight_of_sampled) / sampled_cnt)
        
        sampled_df.loc[:, 'weight'] += weight_to_add
        return sampled_df
    
    def _finish_reduction(self, sampled_df: pd.DataFrame) -> None:
        """
        Finalize the reduction process by setting up the sampling queues.

        :param sampled_df: Final sampled DataFrame.
        """
        if sampled_df.empty:
            raise ValueError("Final sampled DataFrame is empty during finishing step.")
        
        self.sampled_pkt_ids = deque(sampled_df.index)  
        self.sampled_pkt_weights = deque(sampled_df.weight)
        
        self.pkt_id_to_sample = self.sampled_pkt_ids.popleft()
        self.pkt_weight = self.sampled_pkt_weights.popleft()
    
    def process_pkt_headers(self, pkt_headers: pd.DataFrame) -> pd.DataFrame:
        """
        Process packet headers and apply uniform reduction.

        :param pkt_headers: Original packet headers as DataFrame.
        :return: Final reduced DataFrame with adjusted weights.
        """
        if pkt_headers is None or pkt_headers.empty:
            raise ValueError("Input packet headers DataFrame is empty or None.")
        
        if PacketReduction.shared_dedupl_pkts is None:
            PacketReduction.deduplicate(pkt_headers)
    
        sampled_df = self._perform_sampling()
        
        if sampled_df.empty:
            return pd.DataFrame()
        
        sampled_df_weights = self._assign_weights(sampled_df)
        self._finish_reduction(sampled_df_weights)
            
        return sampled_df_weights
    
   
        
        
        
        
    