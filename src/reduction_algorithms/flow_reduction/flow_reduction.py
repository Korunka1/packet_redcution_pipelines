"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Base flow reduction class.
"""

import pandas as pd

from abc import abstractmethod
from reduction_algorithms.base_reduction import BaseReduction

class FlowReduction(BaseReduction):
  """
  Class that provides shared functionality for flow-based reduction algorithms.
  It stores flow-level information derived from packet headers.
  """
  stats = None
  flows = None
  pkt_headers = None
  
  def __init__(self, stats=None):
    """
    Initialize FlowReduction with optional stats. Sets up shared class-level attributes.

    :param stats: Optional statistics tracker (used across all FlowReduction instances).
    """
    super().__init__() 
    
    if stats is not None:
      FlowReduction.stats = stats
    elif FlowReduction.stats is None:
      FlowReduction.stats = stats
      
    FlowReduction.flows = None
    FlowReduction.pkt_headers = None
    self.sampled_flows = {} # Instance-level dict to store sampled flows
    
  @classmethod
  def create_flows(cls, pkt_headers: pd.DataFrame) -> None:
    """
    Creates flow information by grouping packet headers by 5-tuple and aggregating relevant stats.

    :param pkt_headers: DataFrame containing packet header data.

    :raise TypeError: If the input is not a pandas DataFrame.
    :raise ValueError: If required columns are missing.
    """
    if not isinstance(pkt_headers, pd.DataFrame):
      raise TypeError("Expected pkt_headers to be a pandas DataFrame.")
    df = pkt_headers.copy()
    
    required_columns = {"ip_src", "ip_dst", "sport", "dport", "proto", "pkt_id", "service", "length"}
    if not required_columns.issubset(pkt_headers.columns):
      missing_columns = required_columns - set(pkt_headers.columns)
      raise ValueError(f"Missing required columns in pkt_headers: {missing_columns}")
          
    FlowReduction.pkt_headers = df
    df['timestamp_'] = pd.to_datetime(df['timestamp'], unit='s')
    
    # Create a new column for hourly intervals starting from midnight of each day
    df['hourly_window'] = df['timestamp_'].dt.floor('H') 
    
    # Group by 5-tuple and aggregate statistics per flow
    FlowReduction.flows = df.groupby(["hourly_window", "ip_src", "ip_dst", "sport", "dport", "proto"], as_index=False).agg(
        proto=('proto', 'first'),     # Protocol of the flow (same for all packets)
        service=('service', 'first'), # Service label
        pkt_cnt=('pkt_id', 'size'),   # Number of packets in flow
        avg_len=('length', 'mean'),   # Average packet length
        total_len=('length', 'sum'),  # Total bytes transferred
        pkt_ids=('pkt_id', list)      # List of packet IDs belonging to the flow
    )
    
    FlowReduction.flows = FlowReduction.flows.drop(columns=['hourly_window'])
    
  @abstractmethod
  def process_pkt_headers(self, pkt_headers: pd.DataFrame) -> pd.DataFrame:
    """
    Abstract method to be implemented by subclasses for processing packet headers.

    :param pkt_headers: DataFrame containing packet header data.
    """
    pass

    
        
          