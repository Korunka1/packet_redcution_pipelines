"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Unit tests for Uniform reduction.
"""

import os
import sys
import pytest
import pandas as pd
from collections import deque

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../src")))

from reduction_algorithms.packet_reduction.uniform_reduction import UniformReduction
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
def uniform_reduction(tmp_path):
    return UniformReduction(
        r_pcap_file_path=str(tmp_path / "dummy.pcap"),
        weights_file_path=str(tmp_path / "weights.csv"),
        stats=Statistics(),
        target_sampled_cnt=10
    )


def test_perform_sampling(uniform_reduction, mock_pkt_headers):
    """
    Tests the _perform_sampling method of the UniformReduction class.
    Ensures that the sampling returns a DataFrame with the correct columns.
    """
    PacketReduction.shared_dedupl_pkts = mock_pkt_headers
    sampled = uniform_reduction._perform_sampling()

    assert isinstance(sampled, pd.DataFrame)
    assert all(col in sampled.columns for col in mock_pkt_headers.columns)


def test_assign_weights(uniform_reduction, mock_pkt_headers):
    """
    Tests the _assign_weights method of the UniformReduction class.
    Ensures that a weight column is added to the sampled packets and 
    that all weights are non-negative.
    """
    PacketReduction.shared_dedupl_pkts = mock_pkt_headers
    PacketReduction.num_pkts = len(mock_pkt_headers)

    sampled = uniform_reduction._perform_sampling()
    if sampled.empty:
        return

    sampled_weighted = uniform_reduction._assign_weights(sampled)

    assert 'weight' in sampled_weighted.columns
    assert sampled_weighted['weight'].min() >= 0


def test_finish_reduction(uniform_reduction, mock_pkt_headers):
    """
    Tests the _finish_reduction method of the UniformReduction class.
    Ensures that the sampled packet IDs and weights are stored in deques.
    Also checks that the final packet ID is included in the sampled data.
    """
    sampled = mock_pkt_headers.copy()
    sampled.set_index('pkt_id', inplace=True)

    uniform_reduction._finish_reduction(sampled)

    assert isinstance(uniform_reduction.sampled_pkt_ids, deque)
    assert isinstance(uniform_reduction.sampled_pkt_weights, deque)
    assert uniform_reduction.pkt_id_to_sample in sampled.index


def test_process_pkt_headers(uniform_reduction, mock_pkt_headers):
    """
    Full pipeline test of the process_pkt_headers method in the UniformReduction class.
    Ensures that the method returns a non-empty DataFrame with the correct columns.
    """
    PacketReduction.shared_dedupl_pkts = None
    PacketReduction.num_pkts = 10

    result = uniform_reduction.process_pkt_headers(mock_pkt_headers)
    columns = ["ip_src", "ip_dst", "length", "proto", "service", "timestamp", "ttl", "tcp_flag", "weight"]

    assert isinstance(result, pd.DataFrame)
    assert not result.empty
    assert all(col in result.columns for col in columns)
