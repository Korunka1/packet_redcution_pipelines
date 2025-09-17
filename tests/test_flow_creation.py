"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Unit tests for flow creation.
"""

import os
import sys
import pytest
import pandas as pd
import numpy as np
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../src")))
from unittest.mock import MagicMock
from reduction_algorithms.flow_reduction.flow_reduction import FlowReduction
from reduction_algorithms.flow_reduction.cluster_reduction import ClusterReduction


@pytest.fixture
def mock_pkt_headers():
    # Sample packet header DataFrame for testing
    data = {
        'pkt_id': [0, 1, 2, 3, 4],
        'length': [100, 200, 150, 120, 180],
        'proto': ['TCP', 'TCP', 'UDP', 'UDP', 'TCP'],
        'service': [80, 80, 53, 53, 80],
        'ip_src': [b'\x0A\x00\x00\x01', b'\x0A\x00\x00\x01', b'\x0A\x00\x00\x02', b'\x0A\x00\x00\x02', b'\x0A\x00\x00\x01'],
        'ip_dst': [b'\x0A\x00\x00\x02', b'\x0A\x00\x00\x03', b'\x0A\x00\x00\x01', b'\x0A\x00\x00\x01', b'\x0A\x00\x00\x03'],
        'sport': [12345, 12345, 23456, 23456, 12345],
        'dport': [80, 80, 53, 53, 443],
        'tcp_flag': ['SYN', 'SYN', 'ACK', 'ACK', 'FIN'],
        'timestamp': [1, 2, 3, 4, 5]
    }
    return pd.DataFrame(data)

@pytest.fixture
def cluster_reduction(tmp_path):
    return ClusterReduction(
        stats=None,
        r_pcap_file_path=str(tmp_path / "dummy.pcap"),
        weights_file_path=str(tmp_path / "weights.csv"),
        min_cluster_repr=10,
        low_sampling_prob=0.05,
        target_sampled_cnt=100
    )

def test_create_flows_valid(mock_pkt_headers, cluster_reduction):
    """
    Test that create_flows correctly processes valid DataFrame input:
    - Populates FlowReduction.flows
    - Aggregates required fields
    - Produces correct number of grouped flows
    """
    cluster_reduction.create_flows(mock_pkt_headers)
    
    assert FlowReduction.flows is not None
    assert isinstance(FlowReduction.flows, pd.DataFrame)
    assert 'ip_src' in FlowReduction.flows.columns
    assert 'pkt_cnt' in FlowReduction.flows.columns
    assert 'total_len' in FlowReduction.flows.columns
    assert 'pkt_ids' in FlowReduction.flows.columns
    assert FlowReduction.flows.shape[0] == 4

def test_create_flows_invalid_input(cluster_reduction):
    """
    Test that create_flows raises TypeError when passed a non-DataFrame input.
    """
    with pytest.raises(TypeError):
        cluster_reduction.create_flows("invalid_input") 

def test_create_flows_pkt_ids(mock_pkt_headers, cluster_reduction):
    """
    Test that the 'pkt_ids' column is properly aggregated as lists and contains correct counts.
    """
    cluster_reduction.create_flows(mock_pkt_headers)
    
    assert isinstance(FlowReduction.flows['pkt_ids'].iloc[0], list)
    assert len(FlowReduction.flows['pkt_ids'].iloc[3]) == 2 
    
def test_create_flows_length_calculations(mock_pkt_headers, cluster_reduction):
    """
    Test the correctness of length calculations: avg_len and total_len.
    """
    cluster_reduction.create_flows(mock_pkt_headers)
    
    assert FlowReduction.flows['avg_len'].iloc[3] == 135  
    assert FlowReduction.flows['total_len'].iloc[3] == 270 


