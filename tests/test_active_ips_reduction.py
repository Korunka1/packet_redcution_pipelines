"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Unit tests for Active IPs reduction.
"""

import os
import sys
import pytest
import pandas as pd
import numpy as np
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../src")))
from reduction_algorithms.flow_reduction.active_ips_reduction import ActiveIPsReduction
from reduction_algorithms.flow_reduction.flow_reduction import FlowReduction
from stats.stats import Statistics

@pytest.fixture
def mock_pkt_headers():
    data = {
        'pkt_id': list(range(10)),
        'length': [100, 200, 150, 120, 180, 160, 140, 130, 170, 110],
        'proto': ['TCP']*10,
        'service': [80]*10,
        'ip_src': [b'\x0A\x00\x00\x01']*10,
        'ip_dst': [b'\x0A\x00\x00\x03']*10,
        'sport': [12345]*10,
        'dport': [80]*10,
        'tcp_flag': ['SYN']*10,
        'weight': [1]*10,
        'timestamp': list(range(1, 11)),
        'ttl' : [1] * 10
    }
    return pd.DataFrame(data)

@pytest.fixture
def active_ips_reduction(tmp_path):
    return ActiveIPsReduction(
        stats=None,
        r_pcap_file_path=str(tmp_path / "dummy.pcap"),
        weights_file_path=str(tmp_path / "weights.csv"),
        min_service_repr=10,
        low_service_sampl_prob=0.05,
        target_sampled_cnt=100
    )

def test_get_top_active_ips(active_ips_reduction):
    """
    Tests _get_top_active_ips returns expected number of rows and proper columns
    based on the most active IPs per service.
    """
    FlowReduction.flows = pd.DataFrame({
        'service': [80, 80, 80, 80, 80, 80, 53, 53, 53, 53],
        'ip_src': [b'\x0A\x00\x00\x01', b'\x0A\x00\x00\x01', b'\x0A\x00\x00\x02', b'\x0A\x00\x00\x03', 
                   b'\x0A\x00\x00\x01', b'\x0A\x00\x00\x03', b'\x0A\x00\x00\x02', b'\x0A\x00\x00\x02', 
                   b'\x0A\x00\x00\x01', b'\x0A\x00\x00\x03']
    })
    result = active_ips_reduction._get_top_active_ips(top_n=1)
    
    assert result.shape[0] == 5  
    assert 'service' in result.columns
    assert 'ip_src' in result.columns

def test_calculate_sampling_probabilities(active_ips_reduction):
    """
    Ensures sampling probabilities are calculated and stored for each service.
    """
    FlowReduction.flows = pd.DataFrame({
        'service': [80, 80, 80, 53, 53, 53],
        'ip_src': [b'\x0A\x00\x00\x01', b'\x0A\x00\x00\x01', b'\x0A\x00\x00\x02', b'\x0A\x00\x00\x02', 
                   b'\x0A\x00\x00\x03', b'\x0A\x00\x00\x01'],
        'pkt_cnt': [5, 10, 15, 5, 7, 20]
    })
    active_ips_reduction._calculate_sampling_probabilities(FlowReduction.flows)
    
    # Validate presence of probabilities for known services
    assert 80 in active_ips_reduction.service_sampling_probs
    assert 53 in active_ips_reduction.service_sampling_probs
    assert isinstance(active_ips_reduction.service_sampling_probs[80], float)

def test_sample_flows(active_ips_reduction):
    """
    Tests if sampling selects a subset of flows and maintains valid structure.
    """
    FlowReduction.flows = pd.DataFrame({
        'service': [80, 80, 80, 53, 53, 53],
        'ip_src': [b'\x0A\x00\x00\x01', b'\x0A\x00\x00\x01', b'\x0A\x00\x00\x02', b'\x0A\x00\x00\x02', 
                   b'\x0A\x00\x00\x03', b'\x0A\x00\x00\x01'],
        'pkt_cnt': [3, 3, 3, 3, 3, 5],
        'pkt_ids': [[0,1,2], [3,4,5], [6,7,8], [9,10,11], [12,13,14], [15,16,17,18,19]]
    })
    active_ips_reduction._calculate_sampling_probabilities(FlowReduction.flows)
    sampled_flows = active_ips_reduction._sample_flows(FlowReduction.flows)
    
    assert isinstance(sampled_flows, pd.DataFrame)
    assert sum(sampled_flows['pkt_ids'].apply(len)) == 19
    assert not sampled_flows.empty

def test_assign_weights(active_ips_reduction, mock_pkt_headers):
    """
    Ensures that weights are assigned correctly based on service ratios.
    """
    sampled_flows = pd.DataFrame({
        'service': [80, 80, 53],
        'pkt_ids': [[0,1,2], [3,4,5], [6,7,8]]
    })
    FlowReduction.pkt_headers = mock_pkt_headers
    FlowReduction.stats = Statistics()
    FlowReduction.stats.service_ratios = {53: 0.3, 80: 0.6}
    weighted_df = active_ips_reduction._assign_weights(sampled_flows)
    assert 'weight' in weighted_df.columns
    assert weighted_df.shape[0] == 9

def test_prepare_final_sample(active_ips_reduction):
    """
    Verifies that the method correctly builds internal structures.
    """
    sampled_flows = pd.DataFrame({
        'service': [80, 80, 53],
        'pkt_id': [2,3,1],
        'weight': [1, 2, 3]
    })
    active_ips_reduction._prepare_final_sample(sampled_flows)
    
    assert 1 not in active_ips_reduction.sampled_pkt_ids
    assert 3 not in active_ips_reduction.sampled_pkt_weights

def test_process_pkt_headers(active_ips_reduction, mock_pkt_headers):
    """
    Full flow integration test to check end-to-end processing of packet headers.
    Ensures output contains all expected columns and data is not empty.
    """
    FlowReduction.flows = pd.DataFrame({
        'pkt_cnt': [5, 5, 5, 5],
        'total_len': [600, 600, 600, 600],
        'avg_len': [100, 100, 100, 100],
        'pkt_ids': [[0,1,2,3,4], [5,6,7,8,9], [10,11,12,13,14], [15,16,17,18,19]],
        'ip_src': [b'\x0A\x01\x00\x01'] * 4,
        'service': [80, 80, 53, 53],
    })
    FlowReduction.pkt_headers = mock_pkt_headers
    FlowReduction.pkt_headers = FlowReduction.pkt_headers.drop(columns=["weight"])
    result = active_ips_reduction.process_pkt_headers(mock_pkt_headers)
    
    columns = ["ip_src", "ip_dst", "length", "proto", "service", "timestamp", "ttl", "tcp_flag", "weight"]
    assert isinstance(result, pd.DataFrame)
    assert all(col in result.columns for col in columns)
    assert not result.empty
