"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Reduction class.
"""

import random
import math
import numpy as np
import pandas as pd
from dbscan import DBSCAN 
from collections import deque

from reduction_algorithms.flow_reduction.flow_reduction import FlowReduction 
from reduction_algorithms.base_reduction import BaseReduction
from constants import NUM_PKTS_PER_FLOW

class ClusterReduction(FlowReduction):
    """
    This class handles the reduction of network flows using clustering (DBSCAN) to select representative flows
    based on statistical characteristics of flows.
    """
    def __init__(self, stats, r_pcap_file_path: str, weights_file_path: str, min_cluster_repr: int, 
                 low_sampling_prob: float, target_sampled_cnt: int):
        """
        Initialize the ClusterReduction class.

        :param stats -- Statistics object used for tracking and service ratios.
        :param r_pcap_file_path -- Path to the reduced pcap file.
        :param weights_file_path -- Path to the weights file for the reduced data.
        :param min_cluster_repr -- Minimum representation for clusters in dataset as percentage in order to be sampled with standard probability.
        :param low_service_sampl_prob -- Probability of sampling clusters whose representation is under min_cluster_repr.
        :param target_sampled_cnt -- Target number of packets to sample.
        """
        super().__init__(stats)
        BaseReduction.__init__(self, weights_file_path, r_pcap_file_path)
        
        self.target_sampled_flow_cnt = math.ceil(target_sampled_cnt / (NUM_PKTS_PER_FLOW) if NUM_PKTS_PER_FLOW > 0 else 1)
        
        self.min_cluster_repr = min_cluster_repr / 100
        self.low_sampling_prob = low_sampling_prob
        

    def _prepare_data_for_clustering(self) -> pd.DataFrame:
        """
        Prepare numerical flow features for clustering. Applies logarithmic scaling
        to account for feature skewness.

        :return: DataFrame ready for clustering.
        """
        df = FlowReduction.flows.copy()
        
        columns_to_keep = ["pkt_cnt", "total_len", "avg_len", "pkt_ids"]
        df = df[columns_to_keep]
        
        # Apply log transform to reduce skew and scale values
        df[['pkt_cnt_log', 'total_len', 'avg_len']] = np.where(
            (df[['pkt_cnt', 'total_len', 'avg_len']] > 0),  
            np.log(df[[ 'pkt_cnt', 'total_len', 'avg_len']]),  
            np.nan  
        )
        return df
    
    def _run_clustering(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Apply DBSCAN clustering to the flow data.

        :param df: DataFrame containing features for clustering.

        :return: DataFrame with cluster labels.
        """
        if df.empty:
            raise ValueError("Input DataFrame for clustering is empty.")
        
        data_for_clustering = df[['pkt_cnt_log', 'total_len', 'avg_len']].values
        labels, _ = DBSCAN(data_for_clustering, eps=0.02, min_samples=1)   
        df['cluster_labels'] = labels
        
        columns_to_keep = ["pkt_cnt", "cluster_labels", "pkt_ids"]
        df = df[columns_to_keep]

        df = df[df['cluster_labels'] != -1] # Remove noise/outliers
        
        return df
    
    def _calculate_sampling_probabilities(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Calculate sampling probabilities based on cluster ratios.

        :param df: DataFrame containing clustered flows.

        :return: DataFrame with added sampling_probability column.
        """
        if df.empty:
            raise ValueError("Clustered flow DataFrame is empty.")
        
        total_flows = df.shape[0]
        cluster_flow_cnts = df['cluster_labels'].value_counts()
        cluster_ratios = cluster_flow_cnts / total_flows
        
        desired_flows_per_cluster = (cluster_ratios * self.target_sampled_flow_cnt).round().astype(int)
        sampling_probs = (desired_flows_per_cluster / cluster_flow_cnts).clip(upper=1.0)
        
        df['sampling_probability'] = df['cluster_labels'].map(sampling_probs).fillna(0) 
        df['sampling_probability'] = np.where(
            df['cluster_labels'].map(cluster_ratios).fillna(0) < self.min_cluster_repr,
            self.low_sampling_prob,  
            df['sampling_probability']  
        )
        
        return df
    
    def _sample_flows(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Sample flows based on sampling probabilities.

        :param df: DataFrame with calculated sampling probabilities.

        :return: Sampled flows as a new DataFrame.
        """
        if df.empty:
            raise ValueError("DataFrame with sampling probabilities is empty.")
        
        random_numbers = np.random.rand(len(df))
        sampled_mask = random_numbers < df['sampling_probability']
        sampled_flows = df[sampled_mask].copy()
        
        # If a flow has too many packets, limit to 4
        mask = sampled_flows["pkt_cnt"] > NUM_PKTS_PER_FLOW
        sampled_flows.loc[mask, "pkt_ids"] = sampled_flows.loc[mask, "pkt_ids"].map(lambda pkt_list: [pkt_list[0], pkt_list[1], pkt_list[-1], random.choice(pkt_list[2:-1])])

        return sampled_flows

    def _calculate_cluster_weights(self, sampled_flows: pd.DataFrame, all_flows: pd.DataFrame) -> dict:
        """
        Calculate weights for each cluster based on original vs sampled packet counts.

        :param sampled_flows: Sampled flows.
        :param all_flows: All clustered flows.

        :return: Dictionary mapping cluster label to weight.
        """
        if sampled_flows.empty or all_flows.empty:
            raise ValueError("Sampled or all flows DataFrame is empty.")
        
        total = all_flows.explode("pkt_ids").groupby("cluster_labels", as_index=False).agg(pkt_count=("pkt_ids", "count"))
        sampled = sampled_flows.explode("pkt_ids").groupby("cluster_labels", as_index=False).agg(pkt_count=("pkt_ids", "count"))

        weights = total.merge(sampled, on="cluster_labels", suffixes=("_total", "_sampled"))
        weights["pkt_count_sampled"] = weights["pkt_count_sampled"].fillna(0.1).replace(0, 0.1)
        weights["weight"] = round(weights["pkt_count_total"] / weights["pkt_count_sampled"])
        
        return weights.set_index("cluster_labels")["weight"].to_dict()
    
    def _prepare_final_sample(self, sampled_flows: pd.DataFrame) -> pd.DataFrame:
        """
        Prepare final sampled packet DataFrame with weights and packet IDs.

        :param sampled_flows: Sampled flows with weights.

        :return: Final DataFrame ready for writing to pcap.
        """
        if sampled_flows.empty:
            raise ValueError("No sampled flows to prepare final sample.")
        
        sampled_flows = sampled_flows.explode("pkt_ids")
        sampled_flows = sampled_flows.sort_values("pkt_ids").reset_index(drop=True)

        self.sampled_pkt_weights = deque(sampled_flows.weight)
        self.sampled_pkt_ids = deque(sampled_flows.pkt_ids)

        self.pkt_id_to_sample = self.sampled_pkt_ids.popleft()
        self.pkt_weight = self.sampled_pkt_weights.popleft()

        sampled_flows = sampled_flows.rename(columns={"pkt_ids": "pkt_id"})
        sampled_flows.drop(columns=["cluster_labels", "sampling_probability"], inplace=True)

        return sampled_flows
      
    def _build_sampled_dataframe(self, sampled_flows: pd.DataFrame) -> pd.DataFrame:
        """
        Merge sampled packets with original packet headers.

        :param sampled_flows: Sampled flows with packet IDs and weights.

        :return: Full sampled packet DataFrame including original headers.
        """
        if sampled_flows.empty:
            raise ValueError("Sampled flows DataFrame is empty.")
        
        return FlowReduction.pkt_headers.merge(sampled_flows, on="pkt_id", how='right')  
        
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
            
        df = self._prepare_data_for_clustering()
        df = self._run_clustering(df)
        if df.empty:
            return pd.DataFrame()
        
        df = self._calculate_sampling_probabilities(df)
        
        sampled_flows = self._sample_flows(df)
        if sampled_flows.empty:
            return pd.DataFrame()
        
        cluster_weights = self._calculate_cluster_weights(sampled_flows, df)
        sampled_flows["weight"] = sampled_flows["cluster_labels"].map(cluster_weights)  
       
        final_sample = self._prepare_final_sample(sampled_flows)        
        
        return self._build_sampled_dataframe(final_sample)
        
        
        