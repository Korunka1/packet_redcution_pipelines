"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Main pipeline.
"""

import os
import dpkt

import logging

from constants import avail_red_types
from packet_parser import PacketParser
from stats.stats import Statistics
from reduction_algorithms.reduction_factory import ReductionFactory
from reduction_algorithms.packet_reduction.packet_reduction import PacketReduction

class PcapProcessor:
    """
    PcapProcessor is the central class responsible for managing the full
    processing pipeline of PCAP files. It handles loading input files, parsing
    packet headers, applying reduction algorithms, collecting statistics, and
    saving output data. The class supports both full-batch and per-file
    processing modes, depending on user-defined arguments.

    It acts as a coordinator between parsers, reducers, and statistics modules.
    """
    def __init__(self, output_dir: str, args):
        """
        Initializes the PcapProcessor which coordinates the parsing,
        reduction, and statistics collection for PCAP files.

        :param output_dir: Base directory where output (stats, reduced pcaps, weights) will be saved
        :param args: Argument namespace containing user-defined configuration,
                     including input_dir, reduction algorithms, target packet count, etc.

        :raises FileNotFoundError: If no PCAP files (.pcap or .pcapng) are found in the specified input directory
        """
        self.folder_name = args.input_dir
        #self.loop_cnt = loop_cnt
        self.output_dir = output_dir
        self.args = args
        self.pcap_files = sorted([
            os.path.join(self.folder_name, f)
            for f in os.listdir(self.folder_name)
            if f.endswith((".pcap", ".pcapng"))
        ])
        if not self.pcap_files:
            raise FileNotFoundError(f"No .pcap files found in folder: {self.folder_name}")
        self.packet_parser = PacketParser()
        self.stats = Statistics(['original'] + avail_red_types, output_dir)
    
    def process_folder(self) -> None:
        """
        Main entry point to process a folder of PCAP files using reduction algorithms and save results.
        """
        if self.args.reduce_all_at_once:
            self._process_all_packets()    
        else:
            self._process_individual_files()
        
        self._generate_reports()
        
    def _save_selected_packets(self, reduction_instances: dict) -> None:
        """
        Saves selected packets to corresponding reduction instances based on sampling decisions.

        Args:
            reduction_instances (dict): Reduction instance mapping per reduction type
        """
        pkt_id = 0
        for file in self.pcap_files:
            try:
                with open(file, 'rb') as f:
                    reader = dpkt.pcap.Reader(f)
                    for timestamp, pkt in reader:
                        for red_type in self.args.reduction_alg_type:
                            red_instance = reduction_instances.get(red_type)
                            if red_instance and pkt_id == red_instance.pkt_id_to_sample:
                                red_instance.save_packet_and_weight(pkt, timestamp)
                        pkt_id += 1
            except FileNotFoundError:
                logging.warning(f"Could not open {file}, skipping.")
                    
    def _finalize_stats_and_close(self, red_instances: dict) -> None:
        """
        Finalizes statistics for each reduction algorithm and closes all output files.

        Args:
            red_instances (dict): Reduction algorithm instances
        """
        for red_type in ["original"] + self.args.reduction_alg_type:
            self.stats.entropy_calculator.get_unique_cnts_and_entropy(red_type)
            self.stats.get_reduction_percentage(red_type)
            self.stats.flow_analyzer.get_flow_preserv_percentage(red_type)
            #self.stats.save_stats_data(red_type)

        for inst in red_instances.values():
            inst.close_files()
                                    
    def _process_all_packets(self) -> None: 
        """
        Processes all packets from all PCAP files at once, applying reductions and collecting statistics.
        """
        self.packet_parser.extract_headers_all(self.pcap_files) 
        
        if self.packet_parser.packet_headers.shape[0] == 0:
            return
        
        target_pkts = self.args.target_pkts 
        self.stats.update_stats(self.packet_parser.packet_headers, 'original')
        self.stats.service_ratios = {}
        self.stats.service_ratios = self.stats.get_service_ratios_(self.packet_parser.packet_headers)
        # Output directorie
        weight_dir = os.path.join(self.output_dir, f"weights")
        reduced_dir = os.path.join(self.output_dir, f"reduced_pcap")
        os.makedirs(weight_dir, exist_ok=True)
        os.makedirs(reduced_dir, exist_ok=True)
        
        factory = ReductionFactory(self.stats, self.packet_parser.packet_headers, weight_dir, 
                                   reduced_dir, target_pkts, self.args.min_repr, self.args.low_sampling_prob)
      
        red_instances = factory.create(self.args.reduction_alg_type)
        
        PacketReduction.num_pkts = self.packet_parser.packet_headers.shape[0]
    
        for red_type, red_instance in red_instances.items():
                
                reduced = red_instance.process_pkt_headers(self.packet_parser.packet_headers)
                
                if reduced.shape[0] > 0:
                    self.stats.update_stats(reduced, red_type)
        
        self._save_selected_packets(red_instances)
        self._finalize_stats_and_close( red_instances)
            
    def _process_individual_files(self) -> None: 
        """
        Processes PCAP files one at a time, applies reductions, and updates statistics per file.
        """
        
        total_ip_pkts = self.packet_parser.count_ip_packets(self.pcap_files)
      
        for idx, filename in enumerate(self.pcap_files):
            
            self.packet_parser.extract_headers(filename)
            if self.packet_parser.packet_headers.shape[0] == 0:
                continue
        
            curr_pkt_cnt = self.packet_parser.packet_headers.shape[0] 
            target_pkts = round((curr_pkt_cnt / total_ip_pkts) * self.args.target_pkts )
            
            self.stats.update_stats(self.packet_parser.packet_headers, 'original')
            self.stats.service_ratios = {}
            self.stats.service_ratios = self.stats.get_service_ratios_(self.packet_parser.packet_headers)
            
            # Output dirs
            weight_dir = os.path.join(self.output_dir, f"weights")
            reduced_dir = os.path.join(self.output_dir, f"temp/reduced_data")
            os.makedirs(weight_dir, exist_ok=True)
            os.makedirs(reduced_dir, exist_ok=True)
            
            factory = ReductionFactory(self.stats, self.packet_parser.packet_headers, 
                                       weight_dir, reduced_dir, target_pkts, self.args.min_repr, 
                                       self.args.low_sampling_prob, file_index=idx)
           
            red_instances = factory.create(self.args.reduction_alg_type)
            
            PacketReduction.num_pkts = self.packet_parser.packet_headers.shape[0]

            for red_type, red_instance in red_instances.items():
                reduced = red_instance.process_pkt_headers(self.packet_parser.packet_headers)
                if reduced.shape[0] > 0:
                    self.stats.update_stats(reduced, red_type)
            
            self._save_selected_packets(red_instances)
            for inst in red_instances.values():
                inst.close_files()
            
        self._finalize_stats_and_close(red_instances)
        self._merge_pcaps(f"{self.output_dir}/temp/reduced_data", f"{self.output_dir}/reduced_pcap")
                
    def _generate_reports(self):
        for red_type in self.args.reduction_alg_type:
            self.stats.stats_plotter.generate_pdf_report(red_type)
            
    def _merge_pcaps(self, input_folder: str, output_folder: str) -> None:
        """
        Merge all .pcap files from subdirectories of `input_folder` into a single .pcap file
        per subdirectory. The merged .pcap files are saved in `output_folder`.

        :param input_folder (str): Path to the root input directory containing subfolders with .pcap files.
        :param output_folder (str): Path to the directory where merged pcap files will be saved.

        :raise FileNotFoundError: If the input folder does not exist.
        """
        # Validate input directory
        if not os.path.exists(input_folder):
            raise FileNotFoundError(f"Input folder '{input_folder}' does not exist.")
        
        # Create output folder if it doesn't exist
        os.makedirs(output_folder, exist_ok=True)
            
        # Get list of subdirectories within the input folder
        subfolders = [os.path.join(input_folder, d) for d in os.listdir(input_folder) if os.path.isdir(os.path.join(input_folder, d))]

        # Process each subdirectory
        for subfolder in subfolders:
            pcap_files = sorted(
                [os.path.join(subfolder, f) for f in os.listdir(subfolder) if f.endswith(".pcap")])
            if not pcap_files:
                logging.info(f"No .pcap files found in folder: {subfolder}")
                continue
            
            output_pcap_file = os.path.join(output_folder, f"{os.path.basename(subfolder)}.pcap")
            
            try:
                with open(output_pcap_file, 'wb') as out_f:
                    pcap_writer = dpkt.pcap.Writer(out_f)

                    for pcap_file in pcap_files:
                        if os.path.getsize(pcap_file) > 24:  # Minimum size for a valid PCAP file
                            try:
                                with open(pcap_file, 'rb') as f:
                                    pcap_reader = dpkt.pcap.Reader(f)
                                    for timestamp, pkt in pcap_reader:
                                        pcap_writer.writepkt(pkt, timestamp)
                            except (dpkt.UnpackError, EOFError) as e:
                                logging.warning(f"Failed to read '{pcap_file}': {e}")
                        else:
                            logging.warning(f"Skipping '{pcap_file}' — file too small to be a valid pcap.")
            except Exception as e:
                logging.error(f"Failed to write output file '{output_pcap_file}': {e}")
    
  