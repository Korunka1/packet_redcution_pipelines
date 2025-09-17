"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Reduction class.
"""

from reduction_algorithms.packet_reduction.packet_reduction import PacketReduction
from reduction_algorithms.base_reduction import BaseReduction

from collections import deque
import numpy as np
import pandas as pd
import math
from collections import defaultdict

class SubnetBasedReduction(PacketReduction):
    """
    Performs packet reduction using subnet-based sampling strategy.
    Sampling probabilities are determined per packet length groups of each subnet in each service and adjusted
    according to target packet counts.
    """
    def __init__(self, r_pcap_file_path: str, weights_file_path: str, stats: object,
        min_service_repr: float, low_sampling_prob: float, target_sampled_cnt: int, pkt_headers_original: pd.DataFrame):
        """
        Initializes the SubnetBasedReduction object with necessary paths and parameters.
        
        :param r_pcap_file_path: Path to the pcap file to be processed
        :param weights_file_path: Path to the file containing packet weights
        :param stats: Object containing statistical information about the packets
        :param min_service_repr: Minimum representation of service as a percentage (float)
        :param low_sampling_prob: Low probability value used for low-represented services (float)
        :param target_sampled_cnt: Target number of sampled packets (int)
        :param pkt_headers_original: DataFrame containing the original packet headers
        """
        
        super().__init__(stats)
        BaseReduction.__init__(self, weights_file_path, r_pcap_file_path)
        
        self.sampling_probs = defaultdict(dict) # Structure { service: { subnet: [p1, p2, p3] } }
      
        self.min_service_repr = min_service_repr / 100 # Set minimum service representation as a fraction
        self.low_sampling_prob = low_sampling_prob
        
        self.target_sampled_cnt = target_sampled_cnt
        self.pkt_headers_original = pkt_headers_original

    def _get_subnets_and_legth_group(self, pkt_headers: pd.DataFrame, is_deduplicated: bool = False) -> pd.DataFrame:
        """
        Groups packets by subnets and length groups for the provided packet headers.
        
        :param pkt_headers: DataFrame of packet headers to be processed
        :param is_deduplicated: Flag to indicate whether the packets have been deduplicated (default: False)
        :return: DataFrame with added columns for subnet and length group
        """
        if pkt_headers.empty:
            raise ValueError("Packet headers DataFrame is empty. Cannot proceed with subnet grouping.")
        
        df = pkt_headers.copy()
        df = df[['pkt_id', 'ip_src', 'length', 'service']] if not is_deduplicated else df
        subnets = self._get_subnets(df['ip_src'])
        df['subnet'] = subnets
        df['length_group'] = self._get_length_groups(df['length'])
     
        df[['service', 'subnet', 'length_group']] = df[['service', 'subnet', 'length_group']].astype(str)
        return df
    
    def _get_length_groups(self, lengths: pd.Series) -> pd.Series:
        """
        Assigns packets to different length groups based on predefined bin edges.
        
        :param lengths: Series containing packet lengths
        :return: Series of length group labels for each packet
        """
        bin_edges = np.array([0, 100, 1400, np.inf])
        return np.digitize(lengths, bin_edges) - 1
    
    def _get_subnets(self, ip_src: pd.Series) -> np.ndarray:
        """
        Determines the subnet for each packet based on the source IP address.
        
        :param ip_src: Series containing source IP addresses
        :return: Array of subnet identifiers
        """
        ip_src_np = np.array(ip_src.tolist(), dtype=object) 
        subnets = np.empty_like(ip_src_np, dtype=object)
        
        ip_lengths = np.vectorize(len)(ip_src_np)  # Vectorize len to apply it element-wise on ip_src_np
        
        # Create boolean arrays for IPv4 and IPv6 in a single pass
        is_ipv4 = ip_lengths == 4  # All elements where length == 4 (IPv4)
        is_ipv6 = ip_lengths == 16  # All elements where length == 16 (IPv6)
    
        subnets[is_ipv4] = [ip[:3] + b'\x00' for ip in ip_src_np[is_ipv4]]
        subnets[is_ipv6] = [ip[:8] + b'\x00' * 8 for ip in ip_src_np[is_ipv6]]
        subnets = np.vectorize(lambda x: x.hex() if isinstance(x, bytes) else None)(subnets)
        return subnets
    
    def count_sampling_probs(self, grouped_sum: dict, grouped: dict, grouped_deduplicated: dict) -> None:
        """
        Calculates the sampling probabilities for each subnet based on service representation and target count.
        
        :param grouped_sum: Summarized counts for each service and subnet
        :param grouped: Grouped packet data for each service, subnet, and length group
        :param grouped_deduplicated: Grouped data for deduplicated packets
        """
        if self.target_sampled_cnt <= 0:
            raise ValueError("Target sampled count must be greater than 0.")
        
  
        for service, ratio in PacketReduction.stats.service_ratios.items():
            if ratio == 0.0:
                continue
            if ratio < self.min_service_repr:
                subnets_for_service = [entry['subnet'] for entry in grouped_sum.get(str(service), [])]
                for subnet in subnets_for_service:
                    self.sampling_probs[str(service)][subnet] = [self.low_sampling_prob, self.low_sampling_prob, self.low_sampling_prob]
            else:
                target_pkts_service = round(ratio * self.target_sampled_cnt)
                subnets_ratios = grouped_sum[str(service)]
                for subnet_info in subnets_ratios:
                    target_pkts_subnet = round(subnet_info['subnet_ratio'] * target_pkts_service)
                    
                    ratios = grouped.get((str(service), subnet_info['subnet']), [])
                    ratios = sorted(ratios, key=lambda x: int(x['length_group']))
                    
                    target_pkts_subnet_sizegroup = [round(target_pkts_subnet * ratio['length_group_ratio']) for ratio in ratios]
    
                    unique_counts = grouped_deduplicated.get((str(service), subnet_info['subnet']), [])
                    unique_counts = sorted(unique_counts, key=lambda x: int(x['length_group']))
                    self.sampling_probs[str(service)][subnet_info['subnet']] = [0, 0, 0]

                    # Calculate probabilities for each length group
                    for target, ratio in zip(target_pkts_subnet_sizegroup, ratios):
                        length_group = ratio['length_group']
                        self.sampling_probs[str(service)][subnet_info['subnet']][int(length_group)] = min(1.0, target / next((item['count'] for item in unique_counts if item['length_group'] == ratio['length_group']), 0.0001))
                  
    def _get_summarized_data_orig(self, original_subnets: pd.DataFrame) -> tuple:
        """
        Summarizes the original packet data into groups by service, subnet, and length group.
        
        :param original_subnets: DataFrame with original subnets and packet data
        :return: Tuple containing the grouped data and summarized counts
        """
        if original_subnets.empty:
            raise ValueError("Original subnets DataFrame is empty. Cannot summarize data.")
        
        grouped = original_subnets.groupby(['service', 'subnet', 'length_group']).size().reset_index(name='count')
        
        grouped_sum = grouped.groupby(['service', 'subnet'])['count'].sum().reset_index()
        grouped_sum['subnet_ratio'] = grouped_sum.groupby('service')['count'].transform(lambda x: x / x.sum())
        grouped_sum = grouped_sum.groupby('service')[['subnet', 'subnet_ratio']].apply(lambda x: x.to_dict('records')).to_dict()
        
        grouped['subnet_total'] = grouped.groupby(['service', 'subnet'])['count'].transform('sum')
        grouped['length_group_ratio'] = grouped['count'] / grouped['subnet_total']
        grouped = grouped.groupby(['service', 'subnet'])[['length_group', 'length_group_ratio', 'count']].apply(lambda x: x.to_dict('records')).to_dict()
        
        return grouped, grouped_sum
    
    def _get_summarized_dedupl(self, deduplicated_subnets: pd.DataFrame) -> tuple:
        """
        Summarizes the deduplicated packet data into groups by service, subnet, and length group.
        
        :param deduplicated_subnets: DataFrame with deduplicated subnets and packet data
        :return: Tuple containing the deduplicated grouped data and counts
        """
        grouped_deduplicated_total_weights = (
            deduplicated_subnets
            .groupby(['service', 'subnet', 'length_group'])
            .agg(count=('weight', 'size'), total_weight=('weight', 'sum'))
            .reset_index()
        )
        grouped_deduplicated = grouped_deduplicated_total_weights.groupby(['service', 'subnet'])[['length_group' , 'count']].apply(lambda x: x.to_dict('records')).to_dict()
        return grouped_deduplicated_total_weights, grouped_deduplicated
    
    def _perform_sampling(self, deduplicated_subnets: pd.DataFrame) -> pd.DataFrame:
        """
        Performs packet sampling based on the precomputed sampling probabilities.
        
        :param deduplicated_subnets: DataFrame containing deduplicated packets with subnet and length group information
        :return: DataFrame containing the sampled packets
        """
        if deduplicated_subnets.empty:
            raise ValueError("Deduplicated subnets DataFrame is empty. Cannot perform sampling.")
        
        random_numbers = np.random.rand(len(deduplicated_subnets))
        def get_sampling_probability(service: str, subnet: str, length_group: str) -> float:
            """
            Retrieves the sampling probability for a given service, subnet, and length group.
            """
            length_group_index = int(length_group) if isinstance(length_group, str) else length_group
            try:
                return self.sampling_probs[service][subnet][length_group_index]
            except (KeyError, IndexError):
                return 0
            
        # Apply sampling probabilities to the DataFrame
        deduplicated_subnets['sampling_probability'] = deduplicated_subnets.apply(lambda row: get_sampling_probability(row['service'], row['subnet'], row['length_group']), axis=1)
        
        # Perform the sampling: compare random numbers with the sampling probabilities
        sampled_mask = random_numbers < deduplicated_subnets['sampling_probability']
        sampled_df = deduplicated_subnets[sampled_mask]
        return sampled_df
    
    def _assign_weights(self, sampled_df: pd.DataFrame, grouped_deduplicated_total_weights: pd.DataFrame) -> pd.DataFrame:
        """
        Assigns weights to the sampled packets based on the difference in total packet weights before and after sampling.
        
        :param sampled_df: DataFrame containing the sampled packets
        :param grouped_deduplicated_total_weights: DataFrame containing the total weight information for deduplicated packets
        :return: DataFrame with updated weights
        """
        total_weight_by_subnet_groups = (
            sampled_df
            .groupby(['service', 'subnet', 'length_group'])
            .agg(count=('weight', 'size'), total_weight=('weight', 'sum'))
            .reset_index()
        )
        total_weight_by_subnet_groups = total_weight_by_subnet_groups.merge(
            grouped_deduplicated_total_weights[['service', 'subnet', 'length_group', 'total_weight']], 
            on=['service', 'subnet', 'length_group'], 
            how='left', 
            suffixes=('', '_before_sample')
        )
        total_weight_by_subnet_groups['weight_to_add'] = (
            (total_weight_by_subnet_groups['total_weight_before_sample'] - total_weight_by_subnet_groups['total_weight'])
            .div(total_weight_by_subnet_groups['count'].replace(0, np.nan))
            .fillna(0) 
        )
        sampled_df = sampled_df.merge(
            total_weight_by_subnet_groups[['service', 'subnet', 'length_group', 'weight_to_add']], 
            on=['service', 'subnet', 'length_group'], 
            how='left'
        )
        
        sampled_df['weight'] += sampled_df['weight_to_add'].fillna(0)
        return sampled_df
    
    def _finish_reduction(self, sampled_df: pd.DataFrame) -> pd.DataFrame:
        """
        Finalizes the packet reduction by sorting and preparing the sampled DataFrame for further use.
        
        :param sampled_df: DataFrame containing the sampled packets
        :return: DataFrame with the reduced packets, ready for processing
        """
        if sampled_df.empty:
            raise ValueError("Sampled DataFrame is empty. Cannot finish reduction.")
        
        sampled_df.drop(columns=['weight_to_add', 'sampling_probability'], inplace=True, errors='ignore')
        sampled_df = sampled_df.sort_values(by='pkt_id').set_index('pkt_id')
        
        if sampled_df.shape[0] == 0:
            return pd.DataFrame()
        
        self.sampled_pkt_ids = deque(sampled_df.index) 
        self.sampled_pkt_weights = deque(sampled_df.weight)
        
        self.pkt_id_to_sample = self.sampled_pkt_ids.popleft()
        self.pkt_weight = self.sampled_pkt_weights.popleft()

        return sampled_df
    
    def process_pkt_headers(self, pkt_headers: pd.DataFrame) -> pd.DataFrame:
        """
        Process the packet headers to perform packet reduction and assign weights.
        
        :param pkt_headers -- DataFrame containing the packet headers to process.
        
        :return: pd.DataFrame -- The resulting DataFrame with the sampled and weighted packets.
        """
        if not isinstance(pkt_headers, pd.DataFrame):
            raise TypeError("The input 'pkt_headers' must be a pandas DataFrame.")
    
        if PacketReduction.shared_dedupl_pkts is None:
            PacketReduction.deduplicate(pkt_headers)
            
        if self.pkt_headers_original.shape[0] == 0:
            return pd.DataFrame()
        original_subnets = self._get_subnets_and_legth_group(self.pkt_headers_original)
        self.pkt_headers_original = {}
        
        deduplicated_subnets = self._get_subnets_and_legth_group(PacketReduction.shared_dedupl_pkts, is_deduplicated=True)

        grouped, grouped_sum = self._get_summarized_data_orig(original_subnets)
        grouped_deduplicated_total_weights, grouped_deduplicated = self._get_summarized_dedupl(deduplicated_subnets)
      
        self.count_sampling_probs(grouped_sum, grouped, grouped_deduplicated)

        sampled_df = self._perform_sampling(deduplicated_subnets)
        
        if len(sampled_df) == 0:
            return pd.DataFrame()
        
        sampled_df = self._assign_weights(sampled_df, grouped_deduplicated_total_weights)
        return self._finish_reduction(sampled_df)
    