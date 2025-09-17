"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Unit tests for Statistics.
"""

import pytest
import pandas as pd
import numpy as np
import sys
import os

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../src")))
from stats.stats import Statistics

@pytest.fixture
def sample_df():
    data = {
        "length": [100, 200, 150, 100],
        "ttl": [64, 128, 255, 64],
        "proto": ["TCP", "UDP", "UDP", "TCP" ],
        "service": [80, 53, 80, 80],
        "ip_src": [b'\x0A\x01\x00\x01', b'\x0A\x00\x00\x02', b'\x0A\x00\x00\x01', b'\x0A\x01\x00\x01'],
        "ip_dst": [b'\x0A\x02\x00\x03', b'\x0A\x00\x00\x04', b'\x0A\x00\x00\x05', b'\x0A\x02\x00\x03'],
        "sport": [12345, 23456, 12345, 12345],
        "dport": [80, 53, 80, 80],
        "tcp_flag": ["SYN", None, "SYN", "FIN"],
        "weight": [1, 3, 1, 2],
        "timestamp": [1.0, 2.0, 3.0, 4.0],
    }
    return pd.DataFrame(data)

def test_update_hist_data_length(sample_df):
    """
    Tests the histogram update for packet lengths.
    Validates both weighted and unweighted histogram data and normalization logic.
    """
    stats = Statistics(stats_to_measure=["original"], output_dir="output")

    # Call update_hist_data for "length"
    stats.histogram_updater.update_hist_data(sample_df, "original", "length")
    stats.histogram_updater.update_hist_data(sample_df.drop("weight", axis=1, inplace=True), "original", "length")

    # Check if histogram for lengths was updated correctly

    assert stats.stats["original"].hist_pkt_lengths.sum() ==  7
    assert stats.stats["original"].hist_pkt_lengths[2] == 3
    assert stats.stats["original"].hist_pkt_lengths[3] == 1
    assert stats.stats["original"].hist_pkt_lengths[4] == 3
    
    assert stats.stats["original"].hist_pkt_lengths_normalized.sum() ==  4
    assert stats.stats["original"].hist_pkt_lengths_normalized[2] == 2
    assert stats.stats["original"].hist_pkt_lengths_normalized[3] == 1
    assert stats.stats["original"].hist_pkt_lengths_normalized[4] == 1
    
    
def test_update_hist_data_protocols(sample_df):
    """
    Validates histogram update for protocols.
    Ensures protocol counts and mapping logic are correct.
    """
    stats = Statistics(stats_to_measure=["original"], output_dir="output")

    # Call update_hist_data_protocols
    sample_df.drop("weight", axis=1, inplace=True)
    stats.histogram_updater.update_hist_data_protocols(sample_df, "original")

    # Check if protocols were added correctly
    assert len(stats.histogram_updater.protocols_map) == 2  # Should have two unique protocols
    assert stats.stats["original"].hist_protocols.sum() == 4  # Total number of packets

def test_update_flow_stats(sample_df):
    """
    Ensures correct computation of complete TCP flows (SYN and FIN).
    """
    stats = Statistics(stats_to_measure=["original"], output_dir="output")

    # Call update_flow_stats
    stats.flow_analyzer.update_flow_stats(sample_df, "original")

    # Check if the number of total flows is correct (should count unique flows with both SYN and FIN)
    assert stats.stats["original"].total_flows == 1 

def test_update_stats(sample_df):
    """
    Full update of all stats for a dataset.
    Checks that packets and timestamps are correctly tracked.
    """
    stats = Statistics(stats_to_measure=["original"], output_dir="output")

    # Call update_stats to update all statistics
    stats.update_stats(sample_df, "original")

    # Ensure that total packets are updated correctly
    assert stats.stats["original"].total_packets == 4  # 4 packets in sample_df
    assert stats.stats["original"].earliest_timestamp == 1.0
    assert stats.stats["original"].latest_timestamp == 4.0
    
def test_get_unique_cnts_and_entropy(sample_df):
    """
    Tests entropy calculation and unique counting logic.
    Confirms entropy fields are set and subnet parsing works.
    """
    stats = Statistics(stats_to_measure=["original"], output_dir="output")

    # Update stats first to populate required data
    stats.update_stats(sample_df, "original")

    # Get unique counts and entropy
    stats.entropy_calculator.get_unique_cnts_and_entropy("original")

    # Check if entropy calculations were performed
    assert stats.stats["original"].protocols_entropy > 0
    assert stats.stats["original"].services_entropy > 0
    assert stats.stats["original"].subnets_src_entropy > 0
    assert stats.stats["original"].subnets_dst_entropy > 0
    
    assert len(stats.stats["original"].subnets_src) == 4
    assert len(stats.stats["original"].subnets_src_weights) == 7

def test_get_service_ratios(sample_df):
    """
    Tests that the service ratio calculator returns correct proportions.
    """
    stats = Statistics(stats_to_measure=["original"], output_dir="output")

    # Call get_service_ratios_
    ratios = stats.get_service_ratios_(sample_df)

    # Check if the service ratios are correct
    assert isinstance(ratios, dict)
    assert len(ratios) > 0  # There should be service ratios
    assert ratios[53] == 0.25

def test_get_reduction_percentage(sample_df):
    """
    Verifies reduction percentage logic between original and reduced dataframes.
    """
    stats = Statistics(stats_to_measure=["original", "reduced"], output_dir="output")

    # Update stats for both original and reduced
    stats.update_stats(sample_df, "original")
    stats.update_stats(sample_df.drop(1).reset_index(drop=True), "reduced")

    # Get reduction percentage
    stats.get_reduction_percentage("reduced")

    # Check if reduction percentage is calculated
    assert stats.stats["reduced"].reduction_percentage > 0

def test_get_flow_preserv_percentage(sample_df):
    """
    Ensures correct computation of flow preservation percentage.
    Checks if any complete flows are preserved after reduction.
    """
    stats = Statistics(stats_to_measure=["original", "reduced"], output_dir="output")

    # Update stats for both original and reduced
    stats.update_stats(sample_df, "original")
    stats.update_stats(sample_df.drop(3).reset_index(drop=True), "reduced")

    # Get flow preservation percentage
    stats.flow_analyzer.get_flow_preserv_percentage("reduced")

    # Check if flow preservation percentage is calculated
    assert stats.stats["reduced"].percentage_flows_preserved == 0  # No complete flows in the sample

def test_create_subnets(sample_df):
    """
    Tests subnet creation from IP source addresses.
    Ensures subnet strings are correctly extracted and counted.
    """
    stats = Statistics(stats_to_measure=["original"], output_dir="output")

    # Call _create_subnets to generate subnets from source IP
    df = stats.entropy_calculator._create_subnets(sample_df, "ip_src")

    # Check if subnets were created correctly
    assert len(df['subnet']) == 4  # There are 4 source IPs
    assert df['subnet'][0] == '0a010000'  

