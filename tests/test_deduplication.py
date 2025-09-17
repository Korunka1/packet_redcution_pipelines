"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Unit tests for packet deduplication.
"""

import os
import sys
import pytest
import pandas as pd
import numpy as np

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../src")))

from unittest.mock import MagicMock
from reduction_algorithms.packet_reduction.packet_reduction import PacketReduction
from reduction_algorithms.packet_reduction.uniform_reduction import UniformReduction 
from stats.stats import Statistics
from constants import DYNAMIC_PORT, NO_PORT, NO_PORT_ICMP

@pytest.fixture
def mock_pkt_headers():
    return pd.DataFrame({
        'pkt_id': [0, 1, 2, 3, 4, 5, 6, 7],
        'length': [100, 100, 150, 120, 100, 100, 120, 120],
        'proto': ['TCP', 'TCP', 'UDP', 'UDP', 'TCP', 'TCP', 'ICMP', 'ICMP'],
        'service': [80, 80, 53, 53, 80, 80, NO_PORT_ICMP, NO_PORT_ICMP],
        'ip_src': [b'\x0A\x00\x00\x01'] * 8,
        'ip_dst': [b'\x0A\x00\x00\x02'] * 8,
        'sport': [12345] * 8,
        'dport': [12345, 12345, 53, 53, 33435, 33435, NO_PORT, NO_PORT],
        'tcp_flag': ['SYN', 'SYN', 'ACK', 'ACK', 'FIN', 'FIN', '', ''],
        'timestamp': [1, 2, 3, 4, 5, 6, 7, 8],
        'ttl': [64, 64, 64, 64, 64, 64, 64, 64]
    })
    
@pytest.fixture
def packet_reduction(tmp_path):
    return UniformReduction(
        stats=Statistics(),
        r_pcap_file_path=str(tmp_path / "dummy.pcap"),
        weights_file_path=str(tmp_path / "weights.csv"),
        target_sampled_cnt=10
    )


def test_deduplicate_valid_input(mock_pkt_headers, packet_reduction):
    """Tests that deduplication processes valid input and aggregates weights correctly."""
    packet_reduction.deduplicate(mock_pkt_headers)

    dedup_df = PacketReduction.shared_dedupl_pkts

    assert dedup_df is not None
    assert isinstance(dedup_df, pd.DataFrame)
    assert dedup_df.shape[0] == 5
    assert 'weight' in dedup_df.columns
    assert dedup_df['weight'].sum() == len(mock_pkt_headers)

def test_dynamic_port_mapping(mock_pkt_headers, packet_reduction):
    """Tests that dynamic ports like 33435 are retained in deduplication."""
    packet_reduction.deduplicate(mock_pkt_headers)

    dedup_df = PacketReduction.shared_dedupl_pkts

    assert 33435 in dedup_df['dport'].values

def test_service_ratios_called(mock_pkt_headers, packet_reduction):
    """Tests that service ratio statistics are updated and stored correctly."""
    packet_reduction.deduplicate(mock_pkt_headers)

    assert PacketReduction.service_ratios_deduplicated ==  {53: 0.4, 80: 0.4, NO_PORT_ICMP: 0.2}

def test_deduplicated_contains_expected_columns(mock_pkt_headers, packet_reduction):
    """Verifies that deduplicated DataFrame includes all expected columns."""
    packet_reduction.deduplicate(mock_pkt_headers)

    expected_cols = [
        'ip_src', 'ip_dst', 'sport', 'dport', 'length',
        'pkt_id', 'proto', 'service', 'weight',
        'ttl', 'timestamp', 'tcp_flag'
    ]

    actual_cols = PacketReduction.shared_dedupl_pkts.columns.tolist()
    for col in expected_cols:
        assert col in actual_cols

def test_deduplicate_empty_input(packet_reduction):
    """Ensures deduplication handles empty input without crashing and returns empty result."""
    empty_df = pd.DataFrame(columns=[
        'pkt_id', 'length', 'proto', 'service', 'ip_src', 'ip_dst',
        'sport', 'dport', 'tcp_flag', 'timestamp', 'ttl'
    ])
    packet_reduction.deduplicate(empty_df)
    
    # The result of deduplication on an empty DataFrame should also be empty
    assert PacketReduction.shared_dedupl_pkts.empty
