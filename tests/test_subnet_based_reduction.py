"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Unit tests for Subnets reduction.
"""

import os
import sys
import pytest
import pandas as pd
from collections import deque

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../src")))

from reduction_algorithms.packet_reduction.subnet_based_reduction import SubnetBasedReduction
from reduction_algorithms.packet_reduction.packet_reduction import PacketReduction
from stats.stats import Statistics

@pytest.fixture
def mock_pkt_headers():
    data = {
        'pkt_id': list(range(10)),
        'length': [80, 200, 150, 120, 180, 160, 140, 130, 170, 110],
        'proto': ['TCP']*10,
        'service': [80]*5 + [53]*5,
        'ip_src': [b'\x0A\x00\x01\x01'] * 5 + [b'\x0A\x02\x00\x02'] * 5,
        'ip_dst': [b'\x0A\x00\x00\x03']*10,
        'sport': [12345]*10,
        'dport': [80]*10,
        'tcp_flag': ['SYN']*10,
        'weight': [1]*10,
        'ttl' : [64]*10,
        'timestamp': list(range(1, 11)),
    }
    return pd.DataFrame(data)

@pytest.fixture
def subnet_based_reduction(tmp_path, mock_pkt_headers):
    return SubnetBasedReduction(
        r_pcap_file_path=str(tmp_path / "dummy.pcap"),
        weights_file_path=str(tmp_path / "weights.csv"),
        stats=Statistics(),
        min_service_repr=10,
        low_sampling_prob=0.05,
        target_sampled_cnt=10,
        pkt_headers_original=mock_pkt_headers.copy()
    )

def test_subnet_and_length_grouping(subnet_based_reduction, mock_pkt_headers):
    """
    Tests that subnet and length group columns are added correctly to the DataFrame.
    Also ensures only expected group IDs are present.
    """
    df = subnet_based_reduction._get_subnets_and_legth_group(mock_pkt_headers)
    assert 'subnet' in df.columns
    assert 'length_group' in df.columns
    assert all(df['length_group'].astype(int).isin([0, 1]))  # Only 0 and 1 expected in test data

def test_summarization_functions(subnet_based_reduction, mock_pkt_headers):
    """
    Validates internal summarization methods that group packets and compute weight summaries.
    Ensures correct return types for grouped data and summaries.
    """
    subnets = subnet_based_reduction._get_subnets_and_legth_group(mock_pkt_headers)
    subnets_dedupl = subnet_based_reduction._get_subnets_and_legth_group(mock_pkt_headers, True)
    grouped, grouped_sum = subnet_based_reduction._get_summarized_data_orig(subnets)
    dedup_total_weights, dedup_grouped = subnet_based_reduction._get_summarized_dedupl(subnets_dedupl)
    
    assert isinstance(grouped, dict)
    assert isinstance(grouped_sum, dict)
    assert isinstance(dedup_total_weights, pd.DataFrame)
    assert isinstance(dedup_grouped, dict)

def test_count_sampling_probs(subnet_based_reduction, mock_pkt_headers):
    """
    Tests the logic for computing sampling probabilities based on service ratios and subnet grouping.
    Ensures sampling_probs dictionary is populated for each service and subnet.
    """
    PacketReduction.shared_dedupl_pkts = mock_pkt_headers
    subnet_based_reduction.stats.service_ratios = {80: 0.5, 53: 0.5}
    
    orig = subnet_based_reduction._get_subnets_and_legth_group(mock_pkt_headers)
    dedup = subnet_based_reduction._get_subnets_and_legth_group(mock_pkt_headers, is_deduplicated=True)
    grouped, grouped_sum = subnet_based_reduction._get_summarized_data_orig(orig)
    _, dedup_grouped = subnet_based_reduction._get_summarized_dedupl(dedup)
    
    subnet_based_reduction.count_sampling_probs(grouped_sum, grouped, dedup_grouped)
    
    assert '80' in subnet_based_reduction.sampling_probs
    assert '53' in subnet_based_reduction.sampling_probs
    assert '0a000100' in subnet_based_reduction.sampling_probs['80']
    assert '0a020000' in subnet_based_reduction.sampling_probs['53']

def test_sampling_function(subnet_based_reduction, mock_pkt_headers):
    """
    Tests the internal sampling logic that selects packets based on computed probabilities.
    Ensures a DataFrame is returned with the appropriate structure.
    """
    PacketReduction.shared_dedupl_pkts = mock_pkt_headers
    subnet_based_reduction.stats.service_ratios = {80: 0.5, 53: 0.5}
    
    orig = subnet_based_reduction._get_subnets_and_legth_group(mock_pkt_headers)
    dedup = subnet_based_reduction._get_subnets_and_legth_group(mock_pkt_headers, is_deduplicated=True)
    grouped, grouped_sum = subnet_based_reduction._get_summarized_data_orig(orig)
    _, dedup_grouped = subnet_based_reduction._get_summarized_dedupl(dedup)
    
    subnet_based_reduction.count_sampling_probs(grouped_sum, grouped, dedup_grouped)
    sampled = subnet_based_reduction._perform_sampling(dedup)
    
    assert isinstance(sampled, pd.DataFrame)
    assert 'weight' in sampled.columns

def test_weight_assignment(subnet_based_reduction, mock_pkt_headers):
    """
    Validates weight assignment for sampled packets.
    Ensures weight column exists and values are non-negative.
    """
    PacketReduction.shared_dedupl_pkts = mock_pkt_headers
    subnet_based_reduction.stats.service_ratios = {80: 0.5, 53: 0.5}
    
    dedup = subnet_based_reduction._get_subnets_and_legth_group(mock_pkt_headers, is_deduplicated=True)
    _, dedup_grouped = subnet_based_reduction._get_summarized_dedupl(dedup)
    
    dedup['sampling_probability'] = 1.0
    sampled = dedup.copy()
    sampled = subnet_based_reduction._assign_weights(sampled, _)
    
    assert 'weight' in sampled.columns
    assert all(sampled['weight'] >= 0)

def test_finish_reduction(subnet_based_reduction, mock_pkt_headers):
    """
    Tests final formatting and cleanup after sampling is performed.
    Ensures returned DataFrame and deque of sampled packet IDs are valid.
    """
    sampled = mock_pkt_headers.copy()
    sampled['sampling_probability'] = 1.0
    sampled['weight_to_add'] = 0
    sampled.set_index('pkt_id', inplace=True)
    sampled_df = subnet_based_reduction._finish_reduction(sampled.reset_index())
    
    assert isinstance(sampled_df, pd.DataFrame)
    assert isinstance(subnet_based_reduction.sampled_pkt_ids, deque)

def test_process_pkt_headers_full(subnet_based_reduction, mock_pkt_headers):
    """
    Full integration test of the packet header processing pipeline.
    Validates output schema and ensures a non-empty sample is produced.
    """
    PacketReduction.shared_dedupl_pkts = mock_pkt_headers
    PacketReduction.num_pkts = 10
    PacketReduction.service_ratios_deduplicated = {80: 0.5, 53: 0.5}
    subnet_based_reduction.stats.service_ratios = {80: 0.5, 53: 0.5}

    result = subnet_based_reduction.process_pkt_headers(mock_pkt_headers)
    columns = ["ip_src", "ip_dst", "length", "proto", "service", "timestamp", "ttl", "tcp_flag", "weight"]
    assert isinstance(result, pd.DataFrame)
    assert not result.empty
    assert all(col in result.columns for col in columns)
