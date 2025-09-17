"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Class to handle all statistics.
"""

import os
import numpy as np
import pandas as pd

from .stats_data import StatsData
from .histogram_updater import HistogramUpdater
from .entropy_calculator import EntropyCalculator
from .flow_analyzer import FlowAnalyzer
from .stats_plotter import StatsPlotter

from collections import defaultdict
import copy

class Statistics:
    """
    Class to manage dataset statistics.
    """
    def __init__(self, stats_to_measure=[], output_dir=None):
        """
        Initialize the Statistics object with required analyzers and storage structures.
        
        :param stats_to_measure: List of strings indicating types of statistics to track (e.g., ["original", "services"])
        :param output_dir: Path to the directory for saving output data and plots
        """
        self.output_dir = output_dir

        self.stats = {reduction: copy.deepcopy(StatsData()) for reduction in stats_to_measure}
        self.service_ratios = {}
        
        pkt_bins = np.arange(0, 1500 + 50, 50)
        ttl_bins = np.arange(0, 256, 1)
        monitored_services = np.array([20, 21, 22, 23, 25, 53, 80, 110, 143, 443])
        service_bins = np.array(monitored_services.tolist() + [monitored_services[-1] + 1]) 
        
        self.histogram_updater = HistogramUpdater(pkt_bins, ttl_bins, service_bins, monitored_services, self.stats)
        self.entropy_calculator = EntropyCalculator(self.stats)
        self.flow_analyzer = FlowAnalyzer(self.stats)
        self.stats_plotter = StatsPlotter(pkt_bins, ttl_bins, service_bins, monitored_services, self.stats, output_dir, self.histogram_updater)
        
    
    def update_stats(self, pkt_headers: pd.DataFrame, stats_to_update: str) -> None:
        """
        Update all relevant statistics based on a new batch of packet headers.
        
        :param pkt_headers: pandas DataFrame with packet information (length, ttl, proto, service, timestamp, etc.)
        :param stats_to_update: String indicating which reduction/statistic set to update (e.g., "original", "reduced")
        
        """
        required_columns = ["ip_src", "ip_dst", "length", "proto", "service", "timestamp", "ttl", "tcp_flag"]
        if not all(col in pkt_headers.columns for col in required_columns):
            raise ValueError(f"Missing one or more required columns: {', '.join(required_columns)}")
        self.histogram_updater.update_hist_data(pkt_headers, stats_to_update, "length")
        self.histogram_updater.update_hist_data(pkt_headers, stats_to_update, "service")
        self.histogram_updater.update_hist_data(pkt_headers, stats_to_update, "ttl")
        self.histogram_updater.update_hist_data_protocols(pkt_headers, stats_to_update)
        self.entropy_calculator.update_lists(pkt_headers, stats_to_update)
        self.flow_analyzer.update_flow_stats(pkt_headers, stats_to_update)
        self.stats[stats_to_update].total_packets += pkt_headers.shape[0]
        
        if isinstance(pkt_headers, pd.DataFrame) and "timestamp" in pkt_headers.columns:
            self._update_timestamp(pkt_headers, stats_to_update)
            
    def _update_timestamp(self, pkt_headers, stats_to_update):
        """
        Update the earliest and latest timestamps seen in the packet headers.
        
        :param pkt_headers: DataFrame containing a 'timestamp' column
        :param stats_to_update: String key for which stats set to update
        """
        min_timestamp = pkt_headers["timestamp"].min()
        self.stats[stats_to_update].earliest_timestamp = min(min_timestamp, self.stats[stats_to_update].earliest_timestamp)
        
        max_timestamp = pkt_headers["timestamp"].max()
        self.stats[stats_to_update].latest_timestamp = max(max_timestamp, self.stats[stats_to_update].latest_timestamp)
      
    def get_reduction_percentage(self, type):
        """
        Calculate and store the packet reduction percentage compared to the original packet set.
        
        :param type: String indicating which reduced set to compute reduction for (must not be "original")
        """
        if type == "original":
            return
        self.stats[type].reduction_percentage = (
            (self.stats['original'].total_packets - self.stats[type].total_packets)
            / self.stats['original'].total_packets
        ) * 100
   
    def get_service_ratios_(self, pkt_headers: pd.DataFrame) -> dict: 
        """
        Calculate relative frequencies (ratios) of services from a given batch of packets.
        
        :param pkt_headers: DataFrame containing a 'service' column
        :return: Dictionary of {service: ratio}, where ratio is the proportion of packets with that service
        """
        if pkt_headers.shape[0] == 0:
            return
        dport_ratios = pkt_headers["service"].value_counts(normalize=True).to_dict()
        
        return dport_ratios
        
    #def save_stats_data(self, i: int, type: str) -> None:
    def save_stats_data(self, type: str) -> None:
        
        """
        Save current stats to a file.
        
        :param type: String indicating which type of stats to save (e.g., "original", "reduced")
        """
        output_dir = f"{self.output_dir}/stats_data/{type}"
        os.makedirs(output_dir, exist_ok=True)
        
        hist_pkt_lengths_services_dict = dict(self.stats[type].hist_pkt_lengths_services)
        hist_pkt_lengths_services_normalized_dict = dict(self.stats[type].hist_pkt_lengths_services_normalized)
        
        np.savez(f"{output_dir}/stats_{type}.npz",
         pkt_lengths=self.stats[type].hist_pkt_lengths,
         ttl=self.stats[type].hist_ttl,
         services=self.stats[type].hist_services,
         protocols=self.stats[type].hist_protocols,
         service_pkt_lenghts=hist_pkt_lengths_services_dict,
         
         pkt_lengths_normalized=self.stats[type].hist_pkt_lengths_normalized,
         ttl_normalized=self.stats[type].hist_ttl_normalized,
         services_normalized=self.stats[type].hist_services_normalized,
         protocols_normalized=self.stats[type].hist_protocols_normalized,
         service_pkt_lenghts_normalized=hist_pkt_lengths_services_normalized_dict,
         
         protocols_entropy=self.stats[type].protocols_entropy,
         services_entropy=self.stats[type].services_entropy,
         subnets_src_entropy=self.stats[type].subnets_src_entropy,
         subnets_dst_entropy=self.stats[type].subnets_dst_entropy,
         
         protocols_entropy_weights=self.stats[type].protocols_entropy_weights,
         services_entropy_weights=self.stats[type].services_entropy_weights,
         subntes_src_weights_entropy=self.stats[type].subntes_src_weights_entropy,
         subnets_dst_weights_entropy=self.stats[type].subnets_dst_weights_entropy,
         
         unique_protocol_cnt=self.stats[type].unique_protocol_cnt, 
         unique_subnet_src_cnt=self.stats[type].unique_subnet_src_cnt,
         unique_subnet_dst_cnt=self.stats[type].unique_subnet_dst_cnt,
         unique_service_cnt=self.stats[type].unique_service_cnt,
         
         reduction_percentage=self.stats[type].reduction_percentage,
         percentage_flows_preserved=self.stats[type].percentage_flows_preserved,
         
         protocol_keys=np.array(list(self.histogram_updater.protocols_map.keys())),
         protocol_indices=np.array(list(self.histogram_updater.protocols_map.values())))
    
        
    def load_stats_data(self, red_type: str) -> None:
        """
        Load all saved stats for a specific reduction type.
        
        :param red_type: String representing the reduction type (e.g., "original", "reduced")
        """
        data_dict = self._load_all_hist_data(red_type)
        averages = self._calculate_averages(data_dict)
        
        data_dict_o = self._load_all_hist_data("original")
        averages_o = self._calculate_averages(data_dict_o)
        
        self._plot_histograms(data_dict, data_dict_o, red_type)
       
    def _load_all_hist_data(self, red_type: str) -> dict:
        """
        Load all histogram files for a given reduction type.
        
        :param red_type: String name of the reduction type
        :return: Dictionary mapping stat names to lists of arrays over multiple runs
        """
        input_dir = f"{self.output_dir}/stats_data/{red_type}"
        data_dict = defaultdict(list)
        
        for filename in sorted(os.listdir(input_dir)):
            if filename.endswith(".npz"):
                data = np.load(os.path.join(input_dir, filename), allow_pickle=True)
                self._append_data(data_dict, data)
        return data_dict
    
    def _append_data(self, data_dict, data):
        """
        Append loaded data to the main dictionary.
        
        :param data_dict: Dictionary of stat keys to lists
        :param data: npz-loaded data object
        """
        
        for key in data:
            data_dict[key].append(data[key])
        
    def _calculate_averages(self, data_dict: dict) -> dict:
        """
        Calculate average values across all saved stat arrays.
        
        :param data_dict: Dictionary of lists of stat arrays
        :return: Dictionary of stat name -> average value
        """
        averages = {
            "protocols_entropy": np.mean(data_dict["protocols_entropy"]),
            "services_entropy": np.mean(data_dict["services_entropy"]),
            "subnets_src_entropy": np.mean(data_dict["subnets_src_entropy"]),
            "subnets_dst_entropy": np.mean(data_dict["subnets_dst_entropy"]),
            "protocols_entropy_weights": np.mean(data_dict["protocols_entropy_weights"]),
            "services_entropy_weights": np.mean(data_dict["services_entropy_weights"]),
            "subntes_src_weights_entropy": np.mean(data_dict["subntes_src_weights_entropy"]),
            "subnets_dst_weights_entropy": np.mean(data_dict["subnets_dst_weights_entropy"]),
            "unique_protocol_cnt": np.mean(data_dict["unique_protocol_cnt"]),
            "unique_subnet_src_cnt": np.mean(data_dict["unique_subnet_src_cnt"]),
            "unique_subnet_dst_cnt": np.mean(data_dict["unique_subnet_dst_cnt"]),
            "unique_service_cnt": np.mean(data_dict["unique_service_cnt"]),
            "reduction_percentage": np.mean(data_dict["reduction_percentage"]),
            "percentage_flows_preserved": np.mean(data_dict["percentage_flows_preserved"]),
        }
        return averages
    
    def _print_averages(self, averages: dict) -> None:
        """
        Print averaged statistics in a human-readable format.
        
        :param averages: Dictionary of average values
        """
        for key, value in averages.items():
            print(f" Average value for {key}: {value}")
            
            
    def _plot_histograms(self, data_dict: dict, data_dict_o: dict, type) -> None:
        """
        :param data_dict: Dictionary of loaded histogram data of reduced dataset
        :param data_dict_o: Dictionary of loaded histogram data of original dataset
        """
        pkt_lengths_all = np.array(data_dict["pkt_lengths"])
        ttl_all = np.array(data_dict["ttl"])
        services_all = np.array(data_dict["services"])
        protocols_all = np.array(data_dict["protocols"])

        pkt_lengths_median = np.median(pkt_lengths_all, axis=0)
        ttl_median = np.median(ttl_all, axis=0)
        services_median = np.median(services_all, axis=0)
        protocols_median = np.median(protocols_all, axis=0)
        
        pkt_lengths_all_normalized = np.array(data_dict["pkt_lengths_normalized"])
        ttl_all_normalized = np.array(data_dict["ttl_normalized"])
        services_all_normalized = np.array(data_dict["services_normalized"])
        protocols_all_normalized = np.array(data_dict["protocols_normalized"])

        pkt_lengths_median_normalized = np.median(pkt_lengths_all_normalized, axis=0)
        ttl_median_normalized = np.median(ttl_all_normalized, axis=0)
        services_median_normalized = np.median(services_all_normalized, axis=0)
        protocols_median_normalized = np.median(protocols_all_normalized, axis=0)
        
        protocol_names = list(data_dict["protocol_keys"])
        
        #--------------------------------------------------
        
        pkt_lengths_all_o = np.array(data_dict_o["pkt_lengths"])
        ttl_all_o = np.array(data_dict_o["ttl"])
        services_all_o = np.array(data_dict_o["services"])
        protocols_all_o = np.array(data_dict_o["protocols"])

        pkt_lengths_median_o = np.median(pkt_lengths_all_o, axis=0)
        ttl_median_o = np.median(ttl_all_o, axis=0)
        services_median_o = np.median(services_all_o, axis=0)
        protocols_median_o = np.median(protocols_all_o, axis=0)
        
        pkt_lengths_all_normalized_o = np.array(data_dict_o["pkt_lengths_normalized"])
        ttl_all_normalized_o = np.array(data_dict_o["ttl_normalized"])
        services_all_normalized_o = np.array(data_dict_o["services_normalized"])
        protocols_all_normalized_o = np.array(data_dict_o["protocols_normalized"])

        
        bin_labels = [f"{self.stats_plotter.pkt_lengths_hist_bins[i]}-{self.stats_plotter.pkt_lengths_hist_bins[i+1]-1}" 
                            for i in range(len(self.stats_plotter.pkt_lengths_hist_bins)-1)]
        
        non_zero_index = np.max(np.nonzero(protocols_median_o)) + 1
        protocols_median_o = protocols_median_o[:non_zero_index]
        protocols_median = protocols_median[:non_zero_index]
        protocols_median_normalized = protocols_median_normalized[:non_zero_index]
        
        self.stats_plotter.plot_histogram_fig("Histogram Packet lengths", bin_labels, pkt_lengths_median_o, pkt_lengths_median, "Bins", "Number of packets", ["original", f"{type}"], "./output/hist_pkt_len.pdf" )
        self.stats_plotter.plot_histogram_fig("Histogram Packet lengths Normalized", bin_labels, pkt_lengths_median_o, pkt_lengths_median_normalized, "Bins", "Number of packets", ["original", f"{type}"], "./output/hist_pkt_len_n.pdf" )
        
        self.stats_plotter.plot_histogram_fig_ttl("Histogram TTL", ttl_median_o, ttl_median_o, ttl_median, "TTL", "Number of packets", ["original", f"{type}"], "./output/hist_ttl.pdf" )
        self.stats_plotter.plot_histogram_fig_ttl("Histogram TTL Normalized", ttl_median_o, ttl_median_o, ttl_median_normalized, "TTL", "Number of packets", ["original", f"{type}"], "./output/hist_ttl_n.pdf" )
        
        self.stats_plotter.plot_histogram_fig_services("Histogram Services", services_median_o, services_median_o, services_median, "Port Number", "Number of packets", ["original", f"{type}"], "./output/hist_services.pdf" )
        self.stats_plotter.plot_histogram_fig_services("Histogram Services Normalized", services_median_o, services_median_normalized, services_median, "Port Number", "Number of packets", ["original", f"{type}"], "./output/hist_services_n.pdf" )
        
        self.stats_plotter.plot_histogram_fig("Histogram Protocols", protocol_names, protocols_median_o, protocols_median, "Protocol", "Number of packets", ["original", f"{type}"], "./output/hist_protocols.pdf" )
        self.stats_plotter.plot_histogram_fig("Histogram Protocols Normalized", protocol_names, protocols_median_o, protocols_median_normalized, "Protocol", "Number of packets", ["original", f"{type}"], "./output/hist_protocols_n.pdf" )
        
        
        
        
        
        
        
    

        
        
    
        


        
    
        
   