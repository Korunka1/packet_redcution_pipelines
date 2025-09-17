"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Unit tests for Services reduction.
"""

import os
import sys
import pytest
import pandas as pd
import numpy as np
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../src")))
from collections import defaultdict, deque
from reduction_algorithms.packet_reduction.service_based_reduction import ServiceBasedReduction
from reduction_algorithms.packet_reduction.packet_reduction import PacketReduction
from stats.stats import Statistics

@pytest.fixture
def mock_pkt_headers():
    data = {
        'pkt_id': list(range(10)),
        'length': [100, 200, 150, 120, 180, 160, 140, 130, 170, 110],
        'proto': ['TCP']*10,
        'service': [80, 80, 80, 80, 80, 53, 53, 53, 53, 53],
        'ip_src': [b'\x0A\x00\x00\x01']*10,
        'ip_dst': [b'\x0A\x00\x00\x03']*10,
        'sport': [12345]*10,
        'dport': [80]*10,
        'tcp_flag': ['SYN']*10,
        'weight': [1]*10,
        'ttl' : [64] * 10,
        'timestamp': list(range(1, 11)),
    }
    return pd.DataFrame(data)

@pytest.fixture
def port_based_reduction(tmp_path):
    return ServiceBasedReduction(
        r_pcap_file_path=str(tmp_path / "dummy.pcap"),
        weights_file_path=str(tmp_path / "weights.csv"),
        stats=Statistics(),
        min_service_repr=10,
        low_sampling_prob=0.05,
        target_sampled_cnt=10
    )

def test_count_service_sampling_probability(port_based_reduction, mock_pkt_headers):
    """
    Verifies that sampling probabilities for services are correctly set to 1.0.
    """
    PacketReduction.shared_dedupl_pkts = mock_pkt_headers
    PacketReduction.service_ratios_deduplicated = {80: 0.5, 53: 0.5}
    port_based_reduction.stats.service_ratios = {80: 0.5, 53: 0.5}
    port_based_reduction._count_service_sampling_probability()
    
    assert isinstance(port_based_reduction.service_sampling_probs, defaultdict)
    assert len(port_based_reduction.service_sampling_probs) > 0
    assert port_based_reduction.service_sampling_probs == {80: 1, 53: 1}

def test_sample_packets(port_based_reduction, mock_pkt_headers):
    """
    Tests the _sample_packets method to ensure it returns a non-empty DataFrame
    with pkt_id as index and valid structure.
    """
    PacketReduction.shared_dedupl_pkts = mock_pkt_headers
    PacketReduction.service_ratios_deduplicated = {80: 0.5, 53: 0.5}
    port_based_reduction.stats.service_ratios = {80: 0.5, 53: 0.5}
    
    port_based_reduction._count_service_sampling_probability()
    sampled_df = port_based_reduction._sample_packets()
    assert isinstance(sampled_df, pd.DataFrame)
    assert sampled_df.index.name == 'pkt_id'
    assert not sampled_df.empty

def test_calculate_and_add_weights(port_based_reduction, mock_pkt_headers):
    """
    Ensures the _calculate_and_add_weights method correctly adds and updates
    the 'weight' column in the sampled DataFrame.
    """
    PacketReduction.shared_dedupl_pkts = mock_pkt_headers
    PacketReduction.service_ratios_deduplicated = {80: 0.5, 53: 0.5}
    port_based_reduction.stats.service_ratios = {80: 0.5, 53: 0.5}
    
    port_based_reduction._count_service_sampling_probability()
    sampled_df = port_based_reduction._sample_packets()
    port_based_reduction._calculate_and_add_weights(sampled_df)
    assert 'weight' in sampled_df.columns
    assert all(sampled_df['weight'] >= 0)

def test_get_sampled_ids(port_based_reduction, mock_pkt_headers):
    """
    Verifies that _get_sampled_ids correctly extracts and stores sampled
    packet IDs and weights into deques.
    """
    PacketReduction.shared_dedupl_pkts = mock_pkt_headers
    PacketReduction.service_ratios_deduplicated = {80: 0.5, 53: 0.5}
    port_based_reduction.stats.service_ratios = {80: 0.5, 53: 0.5}
    
    port_based_reduction._count_service_sampling_probability()
    sampled_df = port_based_reduction._sample_packets()
    port_based_reduction._calculate_and_add_weights(sampled_df)
    port_based_reduction._get_sampled_ids(sampled_df)
    assert isinstance(port_based_reduction.sampled_pkt_ids, deque)
    assert isinstance(port_based_reduction.sampled_pkt_weights, deque)

def test_process_pkt_headers(port_based_reduction, mock_pkt_headers):
    """
    Full end-to-end test of process_pkt_headers method. Verifies returned DataFrame structure,
    presence of necessary columns, and weight values.
    """
    PacketReduction.shared_dedupl_pkts = mock_pkt_headers
    PacketReduction.num_pkts = 10
    PacketReduction.service_ratios_deduplicated = {80: 0.5, 53: 0.5}
    port_based_reduction.stats.service_ratios = {80: 0.5, 53: 0.5}
    
    result = port_based_reduction.process_pkt_headers(mock_pkt_headers)
    columns = ["ip_src", "ip_dst", "length", "proto", "service", "timestamp", "ttl", "tcp_flag", "weight"]
    assert isinstance(result, pd.DataFrame)
    assert all(col in result.columns for col in columns)
    assert all(result['weight'] == 1)
    assert not result.empty

def test_service_sampling_probability_for_low_sampling(port_based_reduction, mock_pkt_headers):
    """
    Tests the behavior when a service has a ratio below min_service_repr, ensuring
    it is assigned the fallback low_sampling_prob.
    """
    PacketReduction.shared_dedupl_pkts = mock_pkt_headers
    port_based_reduction.min_service_repr = 0.1
    PacketReduction.stats = type('', (), {})()  # Mocking object
    PacketReduction.stats.service_ratios = {'service1': 0.05}  # Below min_service_repr threshold
    port_based_reduction._count_service_sampling_probability()
    assert port_based_reduction.service_sampling_probs['service1'] == port_based_reduction.low_sampling_prob



