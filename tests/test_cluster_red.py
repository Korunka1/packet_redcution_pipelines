"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Unit tests for Clusters reduction.
"""

import os
import sys
import pytest
import pandas as pd
import numpy as np
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../src")))
from reduction_algorithms.flow_reduction.cluster_reduction import ClusterReduction
from reduction_algorithms.flow_reduction.flow_reduction import FlowReduction
from constants import NUM_PKTS_PER_FLOW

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

def test_prepare_data_for_clustering(cluster_reduction):
    """Tests the transformation of flow data into a clustering-ready DataFrame."""
    FlowReduction.flows = pd.DataFrame({
        'pkt_cnt': [5, 5, 5, 5],
        'total_len': [600, 600, 600, 600],
        'avg_len': [100, 100, 100, 100],
        'pkt_ids': [[0,1,2,3,4], [5,6,7,8,9], [10,11,12,13,14], [15,16,17,18,19]]
    })
    df = cluster_reduction._prepare_data_for_clustering()
    assert not df.empty
    assert all(col in df.columns for col in ['pkt_cnt_log', 'total_len', 'avg_len'])

def test_run_clustering(cluster_reduction):
    """Tests that the clustering assigns cluster labels correctly."""
    FlowReduction.flows = pd.DataFrame({
        'pkt_cnt': [5, 5, 5, 5],
        'total_len': [600, 600, 600, 600],
        'avg_len': [100, 100, 100, 100],
        'pkt_ids': [[0,1,2,3,4], [5,6,7,8,9], [10,11,12,13,14], [15,16,17,18,19]]
    })
    df = cluster_reduction._prepare_data_for_clustering()
    clustered_df = cluster_reduction._run_clustering(df)
    assert 'cluster_labels' in clustered_df.columns

def test_calculate_sampling_probabilities(cluster_reduction):
    """Tests calculation of sampling probabilities for each cluster."""
    FlowReduction.flows = pd.DataFrame({
        'pkt_cnt': [5, 5, 5, 5],
        'total_len': [600, 600, 600, 600],
        'avg_len': [100, 100, 100, 100],
        'pkt_ids': [[0,1,2,3,4], [5,6,7,8,9], [10,11,12,13,14], [15,16,17,18,19]]
    })
    df = cluster_reduction._prepare_data_for_clustering()
    clustered_df = cluster_reduction._run_clustering(df)
    probabilities_df = cluster_reduction._calculate_sampling_probabilities(clustered_df)
    assert 'sampling_probability' in probabilities_df.columns
    assert (probabilities_df['sampling_probability'] <= 1.0).all()

def test_sample_flows(cluster_reduction):
    """Tests that flows are sampled based on calculated probabilities."""
    FlowReduction.flows = pd.DataFrame({
        'pkt_cnt': [5, 5, 5, 5],
        'total_len': [600, 600, 600, 600],
        'avg_len': [100, 100, 100, 100],
        'pkt_ids': [[0,1,2,3,4], [5,6,7,8,9], [10,11,12,13,14], [15,16,17,18,19]]
    })
    df = cluster_reduction._prepare_data_for_clustering()
    clustered_df = cluster_reduction._run_clustering(df)
    probabilities_df = cluster_reduction._calculate_sampling_probabilities(clustered_df)
    sampled = cluster_reduction._sample_flows(probabilities_df)
    assert sum(sampled['pkt_ids'].apply(len)) == 16
    assert isinstance(sampled, pd.DataFrame)

def test_calculate_cluster_weights(cluster_reduction):
    """Tests that weights are calculated correctly for sampled clusters."""
    FlowReduction.flows = pd.DataFrame({
        'pkt_cnt': [5, 5, 5, 5],
        'total_len': [600, 600, 600, 600],
        'avg_len': [100, 100, 100, 100],
        'pkt_ids': [[0,1,2,3,4], [5,6,7,8,9], [10,11,12,13,14], [15,16,17,18,19]]
    })
    df = cluster_reduction._prepare_data_for_clustering()
    clustered_df = cluster_reduction._run_clustering(df)
    probabilities_df = cluster_reduction._calculate_sampling_probabilities(clustered_df)
    sampled = cluster_reduction._sample_flows(probabilities_df)
    weights = cluster_reduction._calculate_cluster_weights(sampled, clustered_df)
    assert isinstance(weights, dict)

def test_prepare_final_sample(cluster_reduction):
    """Tests that the final sample is prepared correctly."""
    FlowReduction.flows = pd.DataFrame({
        'pkt_cnt': [5, 5, 5, 5],
        'total_len': [600, 600, 600, 600],
        'avg_len': [100, 100, 100, 100],
        'pkt_ids': [[0,1,2,3,4], [5,6,7,8,9], [10,11,12,13,14], [15,16,17,18,19]]
    })
    df = cluster_reduction._prepare_data_for_clustering()
    clustered_df = cluster_reduction._run_clustering(df)
    probabilities_df = cluster_reduction._calculate_sampling_probabilities(clustered_df)
    sampled = cluster_reduction._sample_flows(probabilities_df)
    weights = cluster_reduction._calculate_cluster_weights(sampled, clustered_df)
    sampled['weight'] = sampled['cluster_labels'].map(weights)
    final_sample = cluster_reduction._prepare_final_sample(sampled)
    
    assert 0 not in cluster_reduction.sampled_pkt_ids
    assert 'pkt_id' in final_sample.columns

def test_process_pkt_headers(cluster_reduction, mock_pkt_headers):
    """
    Full flow integration test to check end-to-end processing of packet headers.
    Ensures output contains all expected columns and data is not empty.
    """
    FlowReduction.pkt_headers=pd.DataFrame({
        "pkt_id": list(range(20)),
        "length": [100, 120, 110, 140, 130] * 4,
        "ttl": [64, 128, 255, 64, 128] * 4,
        "proto": ["TCP", "UDP", "UDP", "TCP", "UDP"] * 4,
        "service": [80, 53, 80, 80, 443] * 4,
        "ip_src": [b'\x0A\x01\x00\x01'] * 5 +
                [b'\x0A\x01\x00\x02'] * 5 +
                [b'\x0A\x02\x00\x01'] * 5 +
                [b'\x0A\x02\x00\x02'] * 5,
        "ip_dst": [b'\x0A\x02\x00\x03'] * 5 +
                [b'\x0A\x02\x00\x04'] * 5 +
                [b'\x0A\x03\x00\x01'] * 5 +
                [b'\x0A\x03\x00\x02'] * 5,
        "sport": [12345, 23456, 34567, 45678, 56789] * 4,
        "dport": [80, 53, 80, 443, 443] * 4,
        "tcp_flag": ["SYN", None, "SYN", "FIN", None] * 4,
        "timestamp": [1.0, 1.1, 1.2, 1.3, 1.4] * 4
    })
    FlowReduction.flows = pd.DataFrame({
        'pkt_cnt': [5, 5, 5, 5],
        'total_len': [600, 600, 600, 600],
        'avg_len': [100, 100, 100, 100],
        'pkt_ids': [[0,1,2,3,4], [5,6,7,8,9], [10,11,12,13,14], [15,16,17,18,19]]
    })
    result = cluster_reduction.process_pkt_headers(mock_pkt_headers)
    columns = ["ip_src", "ip_dst", "length", "proto", "service", "timestamp", "ttl", "tcp_flag", "weight"]
    assert all(col in result.columns for col in columns)
    assert isinstance(result, pd.DataFrame)
    assert not result.empty
    