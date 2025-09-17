"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Class to handle flow-related statictics.
"""

import pandas as pd

class FlowAnalyzer:
    """
    Class for analyzing TCP flow statistics in packet headers.
    """
    def __init__(self, stats):
        """
        Initialize the FlowAnalyzer with a stats dictionary.

        :param stats: A dictionary-like object of StatsData to store statistics about various reduction types.
        """
        self.stats = stats
    def update_flow_stats(self, pkt_headers: pd.DataFrame, stats_to_update: str) -> None:
        """
        Update the total number of complete flows (flows with both SYN and FIN) in the stats.

        :param pkt_headers: DataFrame containing packet header data.
        :param stats_to_update: The key in self.stats to update.
        """
        if not isinstance(pkt_headers, pd.DataFrame):
            return
        
        df = pkt_headers.copy()
        
        df['timestamp_'] = pd.to_datetime(df['timestamp'], unit='s')
        df['hourly_window'] = df['timestamp_'].dt.floor('H') 
        
        # Construct unique flow IDs
        df["flow_id"] = list(zip(df['hourly_window'], df["ip_src"], df["ip_dst"], df["sport"], df["dport"], df["proto"]))
    
        # Identify SYN and FIN flags
        syn_mask = df["tcp_flag"] == "SYN"
        fin_mask = df["tcp_flag"] == "FIN"

        syn_flows = df.loc[syn_mask, "flow_id"]
        fin_flows = df.loc[fin_mask, "flow_id"]

        # Find complete flows (SYN and FIN present)
        syn_set = set(syn_flows)
        fin_set = set(fin_flows)

        complete_flows = syn_set & fin_set

        self.stats[stats_to_update].total_flows += len(complete_flows)
    
    
    def get_flow_preserv_percentage(self, type: str) -> None:
        """
        Calculate the percentage of flows preserved compared to the original dataset.

        :param type: Type of the dataset to evaluate.
        """
        # For original dataset, preservation is 100%
        if type == "original":
            self.stats["original"].percentage_flows_preserved = 100
        else:
            if self.stats['original'].total_flows > 0:
                
                self.stats[type].percentage_flows_preserved = (
                    self.stats[type].total_flows / self.stats['original'].total_flows
                ) * 100