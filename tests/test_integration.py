"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Integration tests for the whole processing pipeline.
"""

import os
import sys
import shutil
import tempfile
import pytest

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../src")))
from pcap_processor import PcapProcessor
from argparse import Namespace
from constants import avail_red_types

@pytest.fixture
def mock_args():
    return Namespace(
        reduction_alg_type=['uniform'],  
        target_pkts=5,
        min_repr=1,
        low_sampling_prob=0.01,
        reduce_all_at_once=True,
        input_dir=None
    )

@pytest.fixture
def temp_env():
    temp_dir = tempfile.mkdtemp()
    yield temp_dir
    shutil.rmtree(temp_dir)

def test_process_folder_integration(temp_env, mock_args):
    """
    Integration test: Ensures that process_folder correctly processes a directory of PCAP files
    using the uniform reduction algorithm and produces output files in expected directories.
    """
    test_pcap_dir = os.path.join(temp_env, "pcaps")
    os.makedirs(test_pcap_dir, exist_ok=True)
    
    # Copy test pcap files into temporary input folder
    pcap1 = os.path.join(os.path.dirname(__file__), "data", "test_example.pcap")
    pcap2 = os.path.join(os.path.dirname(__file__), "data", "test_example2.pcap")
    shutil.copy(pcap1, os.path.join(test_pcap_dir, "test1.pcap"))
    shutil.copy(pcap2, os.path.join(test_pcap_dir, "test2.pcap"))
    
    mock_args.input_dir = test_pcap_dir
    output_dir = os.path.join(temp_env, "output")
    
    processor = PcapProcessor(output_dir=output_dir, args=mock_args)
    
    # Run folder processing
    processor.process_folder()
    
    # Verify directory structure and files created
    assert os.path.isdir(os.path.join(output_dir, "weights"))
    assert os.path.isdir(os.path.join(output_dir, "reduced_pcap"))
    
    weight_files = os.listdir(os.path.join(output_dir, "weights"))
    assert len(weight_files) == 1
    assert "packet_weights_uniform.csv" in weight_files
    
    reduced_files = os.listdir(os.path.join(output_dir, "reduced_pcap"))
    assert len(reduced_files) == 1
    assert "uniform.pcap" in reduced_files
    
    # Check stats data directory
    # stats_dir = os.path.join(output_dir, "stats_data")

    # subdirs = [d for d in os.listdir(stats_dir) if os.path.isdir(os.path.join(stats_dir, d))]
    # assert len(subdirs) == 2
    # assert "uniform" in subdirs
    # assert "original" in subdirs

    # stats_file_path = os.path.join(stats_dir, "uniform", "stats_cycle_uniform.npz")
    # assert os.path.isfile(stats_file_path)

def test_process_folder_individual_files(temp_env, mock_args):
    """
    Integration test: Ensures that when reduce_all_at_once is False,
    the process_folder function handles each PCAP file individually and applies
    multiple reduction algorithms ('uniform', 'services').
    """
    mock_args.reduce_all_at_once = False
    mock_args.reduction_alg_type=['uniform', 'services']

    test_pcap_dir = os.path.join(temp_env, "pcaps")
    os.makedirs(test_pcap_dir, exist_ok=True)

    pcap1 = os.path.join(os.path.dirname(__file__), "data", "test_example.pcap")
    pcap2 = os.path.join(os.path.dirname(__file__), "data", "test_example2.pcap")
    shutil.copy(pcap1, os.path.join(test_pcap_dir, "test1.pcap"))
    shutil.copy(pcap2, os.path.join(test_pcap_dir, "test2.pcap"))

    mock_args.input_dir = test_pcap_dir
    output_dir = os.path.join(temp_env, "output")

    processor = PcapProcessor(output_dir=output_dir, args=mock_args)
    processor.process_folder()

    assert os.path.isdir(os.path.join(output_dir, "weights"))
    assert os.path.isdir(os.path.join(output_dir, "reduced_pcap"))
    
    weight_files = os.listdir(os.path.join(output_dir, "weights"))
    assert len(weight_files) == 2
    assert "packet_weights_uniform.csv" in weight_files
    assert "packet_weights_services.csv" in weight_files
    
    reduced_files = os.listdir(os.path.join(output_dir, "reduced_pcap"))
    assert len(reduced_files) == 2
    assert "uniform.pcap" in reduced_files
    assert "services.pcap" in reduced_files
    
    # stats_dir = os.path.join(output_dir, "stats_data")

    # subdirs = [d for d in os.listdir(stats_dir) if os.path.isdir(os.path.join(stats_dir, d))]
    # assert len(subdirs) == 3
    # assert "uniform" in subdirs
    # assert "services" in subdirs
    # assert "original" in subdirs

    # Check stats data directory
    # stats_file_path = os.path.join(stats_dir, "uniform", "stats_cycle_uniform.npz")
    # stats_file_path2 = os.path.join(stats_dir, "services", "stats_cycle_services.npz")
    # assert os.path.isfile(stats_file_path)
    # assert os.path.isfile(stats_file_path2)
    

