"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Reduction class.
"""

import math
import random
import numpy as np
import pandas as pd
from collections import defaultdict

from collections import deque
from constants import NUM_PKTS_PER_FLOW
from reduction_algorithms.flow_reduction.flow_reduction import FlowReduction
from reduction_algorithms.base_reduction import BaseReduction


class ActiveIPsReduction(FlowReduction):
    """
    This class handles the reduction of network flows based on active IP addresses and services.
    It samples the top active IPs per service and assigns weights based on the original flow data.
    """
    def __init__(self, stats, r_pcap_file_path: str, weights_file_path: str, min_service_repr: float, 
                 low_service_sampl_prob: float, target_sampled_cnt: int):
        """
        Initialize the ActiveIPsReduction class.
        
        :param stats -- Statistics object used for tracking and service ratios.
        :param r_pcap_file_path -- Path to the reduced pcap file.
        :param weights_file_path -- Path to the weights file for the reduced data.
        :param min_service_repr -- Minimum representation for services in dataset as percentage in order to be sampled with standard probability.
        :param low_service_sampl_prob -- Probability of sampling services whose representation is under min_service_repr.
        :param target_sampled_cnt -- Target number of packets to sample.
        """
        super().__init__(stats)
        BaseReduction.__init__(self, weights_file_path, r_pcap_file_path)
        
        self.sampled_cnts = defaultdict(int)
        self.service_sampling_probs = {}
        self.target_sampled_per_service = {}
        
        self.min_service_repr = min_service_repr / 100 # Convert percentage to fraction
        self.low_service_sampl_prob = low_service_sampl_prob
        
        # Calculate the target sampled flow count per flow
        self.target_sampled_flow_cnt = math.ceil(target_sampled_cnt / (NUM_PKTS_PER_FLOW) if NUM_PKTS_PER_FLOW > 0 else 1)
        
    def _get_top_active_ips(self, top_n: int = 10) -> pd.DataFrame:
        """
        Get the top N active IPs for each service based on their occurrence in the flow data.
        
        :param top_n -- The number of top IPs to sample per service (default 10).
        
        :return: pd.DataFrame -- A DataFrame containing the filtered flows with top active IPs.
        """
        # Count how many times each combination of service and source IP appears in the flows
        top_src_ip = FlowReduction.flows.groupby(['service', 'ip_src']).size().reset_index(name='count')

        # Sort by service and count, selecting the top N per service
        top_src_ip = top_src_ip.sort_values(['service', 'count'], ascending=[True, False])
        top_src_ip = top_src_ip.groupby('service').head(top_n)
        
        # Return the DataFrame of filtered flows
        return FlowReduction.flows.merge(top_src_ip[['service', 'ip_src']], on=['service', 'ip_src'], how='inner')
    
    def _calculate_sampling_probabilities(self, filtered_flows: pd.DataFrame) -> None:
        """
        Calculate sampling probabilities for each service based on their ratios in the filtered flows.
        
        :param filtered_flows -- The DataFrame containing the filtered flows to calculate probabilities for.
        """
        if not isinstance(filtered_flows, pd.DataFrame) or filtered_flows.empty:
            raise ValueError("Filtered flows must be a non-empty DataFrame.")
        
        # Get the service ratios from the full flow data
        service_ratios = FlowReduction.flows["service"].value_counts(normalize=True).to_dict()
        filtered_flows_per_service = filtered_flows["service"].value_counts(normalize=False).to_dict()
        
        if self.target_sampled_flow_cnt > 0:  
            for key, value in service_ratios.items():
                if value == 0.0:
                    continue
                
                if value < self.min_service_repr:
                    self.service_sampling_probs[key] = self.low_service_sampl_prob
                else:    
                    # Calculate the target number of flows to sample for each service
                    target_sampled = round(self.target_sampled_flow_cnt * value) 
                    self.service_sampling_probs[key] = target_sampled / filtered_flows_per_service[key] if filtered_flows_per_service[key] > 0 else 1
    
    def _sample_flows(self, filtered_flows: pd.DataFrame) -> pd.DataFrame:
        """
        Sample the flows based on the calculated sampling probabilities.
        
        :param filtered_flows -- The DataFrame containing the flows to sample from.
        
        :return: pd.DataFrame -- A DataFrame containing the sampled flows.
        """
        if not isinstance(filtered_flows, pd.DataFrame) or filtered_flows.empty:
            raise ValueError("Filtered flows must be a non-empty DataFrame.")
        
        random_numbers = np.random.rand(len(filtered_flows))
        service_probabilities = filtered_flows['service'].map(self.service_sampling_probs).fillna(0)
        sampled_mask = random_numbers < service_probabilities

        sampled_flows = filtered_flows[sampled_mask]
        
        # Apply packet count check and modify sampled flow packet IDs if necessary
        mask = sampled_flows["pkt_cnt"] > NUM_PKTS_PER_FLOW
        sampled_flows.loc[mask, "pkt_ids"] = sampled_flows.loc[mask, "pkt_ids"].map(
            lambda pkt_list: [pkt_list[0], pkt_list[1], pkt_list[-1], random.choice(pkt_list[2:-1])]
        )
        
        return sampled_flows

    def _assign_weights(self, sampled_flows: pd.DataFrame) -> pd.DataFrame:
        """
        Assign weights to the sampled flows based on their service representation.
        
        :param sampled_flows -- The DataFrame containing the sampled flows.
        
        :return: pd.DataFrame -- A DataFrame with the assigned weights.
        """
        if not isinstance(sampled_flows, pd.DataFrame) or sampled_flows.empty:
            raise ValueError("Sampled flows must be a non-empty DataFrame.")
        
        sampled_pkt_ids_by_service = sampled_flows.groupby("service")["pkt_ids"].apply(lambda x: x.explode().tolist()).to_dict()
        
        total_pkt_cnt = FlowReduction.pkt_headers.shape[0] if isinstance(FlowReduction.pkt_headers, pd.DataFrame) else 0
        if total_pkt_cnt == 0:
            raise ValueError("Packet headers are not properly loaded.")
        
        weight_to_add = {
            service: round((total_pkt_cnt * FlowReduction.stats.service_ratios[service]) / len(pkts) if len(pkts) > 0 else 1)
            for service, pkts in sampled_pkt_ids_by_service.items()
        }
        
        # Create a DataFrame with the service and packet IDs
        df = pd.DataFrame([(service, pkt) for service, pkt_list in sampled_pkt_ids_by_service.items() for pkt in pkt_list], 
                  columns=["service", "pkt_id"])
        
        if df.shape[0] == 0:
            return pd.DataFrame()
        
        # Add the weight column to the DataFrame
        df["weight"] = df["service"].map(weight_to_add)
        
        return df
        
    def _prepare_final_sample(self, sampled_flows: pd.DataFrame) -> None:
        """
        Prepare the final sample by sorting and extracting packet IDs and weights.
        
        :param sampled_flows -- The DataFrame containing the sampled flows.
        """
        if sampled_flows.shape[0] == 0:
            raise ValueError("Sampled flows must contain data to prepare final sample.")
        
        sampled_flows = sampled_flows.sort_values("pkt_id").reset_index(drop=True)

        self.sampled_pkt_weights = deque(sampled_flows.weight)
        self.sampled_pkt_ids = deque(sampled_flows.pkt_id)

        self.pkt_id_to_sample = self.sampled_pkt_ids.popleft()
        self.pkt_weight = self.sampled_pkt_weights.popleft()
        
    def _build_sampled_dataframe(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Build a DataFrame for the sampled packets by merging with the full packet headers.
        
        :param df -- The DataFrame containing the sampled packet IDs and their associated services.
        
        :return: pd.DataFrame -- A DataFrame containing the sampled packet headers.
        """
        if not isinstance(df, pd.DataFrame) or df.empty:
            raise ValueError("DataFrame containing sampled data must be non-empty.")
        
        sampled_pkts = FlowReduction.pkt_headers.merge(df, on="pkt_id", how='right')
        sampled_pkts = sampled_pkts.drop('service_y', axis=1, errors='ignore')
        sampled_pkts = sampled_pkts.rename(columns={'service_x': 'service'})
        
        return sampled_pkts
    
    def process_pkt_headers(self, pkt_headers: pd.DataFrame) -> pd.DataFrame:
        """
        Process the packet headers to perform flow reduction and assign weights.
        
        :param pkt_headers -- DataFrame containing the packet headers to process.
        
        :return: pd.DataFrame -- The resulting DataFrame with the sampled and weighted packets.
        """
        if not isinstance(pkt_headers, pd.DataFrame) or pkt_headers.empty:
            raise ValueError("Packet headers must be a non-empty DataFrame.")
        
        if FlowReduction.flows is None:
            FlowReduction.create_flows(pkt_headers)

        filtered_flows = self._get_top_active_ips()
        self._calculate_sampling_probabilities(filtered_flows)
        sampled_flows = self._sample_flows(filtered_flows)
        weighted_df = self._assign_weights(sampled_flows)

        if weighted_df.empty:
            return pd.DataFrame()
        
        self._prepare_final_sample(weighted_df)
        return self._build_sampled_dataframe(weighted_df)

        
        
