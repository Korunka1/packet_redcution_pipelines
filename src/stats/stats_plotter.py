"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Class to handle plotting of statictics into PDF report.
"""

import os
import matplotlib.pyplot as plt
import logging

import numpy as np
from matplotlib.backends.backend_pdf import PdfPages

class StatsPlotter: 
    """
        A class for generating PDF reports containing histograms and textual statistics comparison between original and reduced datasets.

        This class creates a series of histograms and comparison tables that summarize the effects of packet reduction methods.
        The reports include data on packet lengths, TTL, services, protocols, and other dataset characteristics.
    """
    
    def __init__(self, pkt_lengths_bins, ttl_bins, service_bins, monitored_services, stats, output_dir, hist_updater):
        """
        Initialize the StatsPlotter with histogram bins and statistics storage.

        :param pkt_lengths_bins: Bin edges for packet length histogram.
        :param ttl_bins: Bin edges for TTL histogram.
        :param service_bins: Bin edges or categories for service histogram.
        :param monitored_services: List of services to be monitored.
        :param stats: A dictionary-like object of StatsData to store statistics about various reduction types.
        :param output_dir: Directory where the generated report will be saved.
        :param hist_updater: An instance of a histogram updater that updates histogram data.
        """
        self.output_dir = output_dir
        self.pkt_lengths_hist_bins = pkt_lengths_bins
        self.ttl_hist_bins = ttl_bins
        self.service_hist_bins = service_bins
        self.monitored_services = monitored_services
        
        self.stats = stats
        self.histogram_updater = hist_updater
        
    def generate_pdf_report(self, type: str, output_path: str = None):
        """
        Generate a PDF report comparing statistics of original and reduced datasets, including histograms and text summaries.

        The report contains histograms for packet lengths, TTL, services, and protocols, and text information about reduction results.

        :param type: Type of reduction method for which the report is generated. This should be a key from the `self.stats` dictionary.
        :param output_path: Optional path where the PDF report will be saved. If not specified, a default location is used.
        """
        from datetime import datetime

        if type not in self.stats:
            return

        stats = self.stats[type]
        stats_orig = self.stats["original"]

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        try:
            earliest_str = datetime.fromtimestamp(stats.earliest_timestamp).strftime('%Y-%m-%d %H:%M:%S')
            earliest_str_orig = datetime.fromtimestamp(stats_orig.earliest_timestamp).strftime('%Y-%m-%d %H:%M:%S')
        except (OSError, OverflowError, ValueError):
            earliest_str = "Invalid timestamp"
            earliest_str_orig = "Invalid timestamp"

        try:
            latest_str = datetime.fromtimestamp(stats.latest_timestamp).strftime('%Y-%m-%d %H:%M:%S')
            latest_str_orig = datetime.fromtimestamp(stats_orig.latest_timestamp).strftime('%Y-%m-%d %H:%M:%S')
        except (OSError, OverflowError, ValueError):
            latest_str = "Invalid timestamp"
            latest_str_orig = "Invalid timestamp"
            
        if output_path is None:
            os.makedirs(f"{self.output_dir}/report", exist_ok=True)
            output_path = f"{self.output_dir}/report/report_{type}.pdf"

        with PdfPages(output_path) as pdf:
            # Histogram 1: Packet Lengths
            try:
                if stats.hist_pkt_lengths.size > 0 and stats_orig.hist_pkt_lengths.size > 0:
                    plt.figure(figsize=(10, 6))
                    bin_labels = [f"{self.pkt_lengths_hist_bins[i]}-{self.pkt_lengths_hist_bins[i+1]-1}" 
                                for i in range(len(self.pkt_lengths_hist_bins)-1)]
                    x = np.arange(len(bin_labels))  
                    width = 0.4
                    plt.bar(x - width/2, stats_orig.hist_pkt_lengths, width=width, label="Original")
                    plt.bar(x + width/2, stats.hist_pkt_lengths, width=width, label=f"{type.capitalize()} reduction")
                    plt.xticks(ticks=x, labels=bin_labels, rotation=45)
                    plt.title("Histogram: Packet Lengths - With Weights")
                    plt.xlabel("Packet length bins (B)")
                    plt.ylabel("Number of packets (log scale)")
                    plt.yscale("log")
                    plt.grid(True, axis='y')
                    plt.legend()
                    plt.tight_layout()
                    pdf.savefig()
                    plt.close()
            except Exception as e:
                logging.warning(f"{type}: Error in packet lengths histogram (with weights): {e}")
            
            try: 
                if stats.hist_pkt_lengths_normalized.size > 0 and stats_orig.hist_pkt_lengths.size > 0:
                    plt.figure(figsize=(10, 6))
                    bin_labels = [f"{self.pkt_lengths_hist_bins[i]}-{self.pkt_lengths_hist_bins[i+1]-1}" 
                                for i in range(len(self.pkt_lengths_hist_bins)-1)]
                    x = np.arange(len(bin_labels)) 
                    width = 0.4
                    plt.bar(x - width/2, stats_orig.hist_pkt_lengths, width=width, label="Original")
                    plt.bar(x + width/2, stats.hist_pkt_lengths_normalized, width=width, label=f"{type.capitalize()} reduction")
                    plt.xticks(ticks=x, labels=bin_labels, rotation=45)
                    plt.title("Histogram: Packet Lengths - Without Weights")
                    plt.xlabel("Packet length bins (B)")
                    plt.ylabel("Number of packets (log scale)")
                    plt.yscale("log")
                    plt.grid(True, axis='y')
                    plt.legend()
                    plt.tight_layout()
                    pdf.savefig()
                    plt.close()
            except Exception as e:
                logging.warning(f"{type}: Error in packet lengths histogram (without weights): {e}")

            # TTL (Time-to-Live)
            try:
                if stats.hist_ttl.size > 0 and stats_orig.hist_ttl.size > 0:
                    plt.figure(figsize=(10, 6))
                    x = np.arange(len(stats.hist_ttl))
                    width = 0.4
                    plt.bar(x - width/2, stats_orig.hist_ttl, width=width, label="Original")
                    plt.bar(x + width/2, stats.hist_ttl, width=width, label=f"{type.capitalize()} reduction")
                    plt.title("Histogram: TTL - With Weights")
                    plt.xlabel("TTL")
                    plt.ylabel("Number of packets (log scale)")
                    plt.yscale("log")
                    plt.grid(True, axis='y')
                    plt.legend()
                    plt.tight_layout()
                    pdf.savefig()
                    plt.close()
            except Exception as e:
                logging.warning(f"{type}: Error in TTL histogram (with weights): {e}")
            
            # TTL (Time-to-Live)
            try:
                if stats.hist_ttl_normalized.size > 0 and stats_orig.hist_ttl.size > 0:
                    plt.figure(figsize=(10, 6))
                    x = np.arange(len(stats.hist_ttl))
                    width = 0.4
                    plt.bar(x - width/2, stats_orig.hist_ttl, width=width, label="Original")
                    plt.bar(x + width/2, stats.hist_ttl_normalized, width=width, label=f"{type.capitalize()} reduction")
                    plt.title("Histogram: TTL - Without Weights")
                    plt.xlabel("TTL")
                    plt.ylabel("Number of packets (log scale)")
                    plt.yscale("log")
                    plt.grid(True, axis='y')
                    plt.legend()
                    plt.tight_layout()
                    pdf.savefig()
                    plt.close()
            except Exception as e:
                logging.warning(f"{type}: Error in TTL histogram (without weights): {e}")

            # Services
            try:
                if stats.hist_services.size > 0 and stats_orig.hist_services.size > 0:
                    plt.figure(figsize=(10, 6))
                    x = np.arange(len(stats.hist_services))
                    width = 0.4
                    plt.bar(x - width/2, stats_orig.hist_services, width=width, label="Original")
                    plt.bar(x + width/2, stats.hist_services, width=width, label=f"{type.capitalize()} reduction")
                    plt.xticks(range(len(self.service_hist_bins)-1), self.service_hist_bins[:-1], rotation=45)
                    plt.title("Histogram: Services - With Weights")
                    plt.xlabel("Port numbers")
                    plt.ylabel("Number of packets (log scale)")
                    plt.yscale("log")
                    plt.grid(True, axis='y')
                    plt.legend()
                    plt.tight_layout()
                    pdf.savefig()
                    plt.close()
            except Exception as e:
                logging.warning(f"{type}: Error in services histogram (with weights): {e}")
            
            try:
                if stats.hist_services_normalized.size > 0 and stats_orig.hist_services.size > 0:
                    plt.figure(figsize=(10, 6))
                    x = np.arange(len(stats.hist_services))
                    width = 0.4
                    plt.bar(x - width/2, stats_orig.hist_services, width=width, label="Original")
                    plt.bar(x + width/2, stats.hist_services_normalized, width=width, label=f"{type.capitalize()} reduction")
                    plt.xticks(range(len(self.service_hist_bins)-1), self.service_hist_bins[:-1], rotation=45)
                    plt.title("Histogram: Services - Without Weights")
                    plt.xlabel("Port numbers")
                    plt.ylabel("Number of packets (log scale)")
                    plt.yscale("log")
                    plt.grid(True, axis='y')
                    plt.legend()
                    plt.tight_layout()
                    pdf.savefig()
                    plt.close()
            except Exception as e:
                logging.warning(f"{type}: Error in services histogram (without weights): {e}")
            
            # Protocols
            try:
                if stats.hist_protocols.size > 0 and stats_orig.hist_protocols.size > 0:
                    non_zero_index = np.max(np.nonzero(stats.hist_protocols)) + 1
                    stats.hist_protocols = stats.hist_protocols[:non_zero_index]
                    stats_orig.hist_protocols = stats_orig.hist_protocols[:non_zero_index]
                    plt.figure(figsize=(10, 6))
                    x = np.arange(len(stats.hist_protocols))
                    width = 0.4
                    plt.bar(x - width/2, stats_orig.hist_protocols, width=width, label="Original")
                    plt.bar(x + width/2, stats.hist_protocols, width=width, label=f"{type.capitalize()} reduction")
                    plt.xticks(range(len(self.histogram_updater.protocols_set)), self.histogram_updater.protocols_set, rotation=45)
                    plt.title("Histogram: Protocols - With Weights")
                    plt.xlabel("Protocol names")
                    plt.ylabel("Number of packets (log scale)")
                    plt.yscale("log")
                    plt.grid(True, axis='y')
                    plt.legend()
                    plt.tight_layout()
                    pdf.savefig()
                    plt.close()
            except Exception as e:
                logging.warning(f"{type}: Error in protocols histogram (with weights): {e}")
                
            try:
                if stats.hist_protocols_normalized.size > 0 and stats_orig.hist_protocols.size > 0:
                    non_zero_index = np.max(np.nonzero(stats.hist_protocols_normalized)) + 1
                    stats.hist_protocols_normalized = stats.hist_protocols_normalized[:non_zero_index]
                    stats_orig.hist_protocols = stats_orig.hist_protocols[:non_zero_index]
                    plt.figure(figsize=(10, 6))
                    x = np.arange(len(stats.hist_protocols_normalized))
                    width = 0.4
                    plt.bar(x - width/2, stats_orig.hist_protocols, width=width, label="Original")
                    plt.bar(x + width/2, stats.hist_protocols_normalized, width=width, label=f"{type.capitalize()} reduction")
                    plt.xticks(range(len(self.histogram_updater.protocols_set)), self.histogram_updater.protocols_set, rotation=45)
                    plt.title("Histogram: Protocols - Without Weights")
                    plt.xlabel("Protocol names")
                    plt.ylabel("Number of packets (log scale)")
                    plt.yscale("log")
                    plt.grid(True, axis='y')
                    plt.legend()
                    plt.tight_layout()
                    pdf.savefig()
                    plt.close()
            except Exception as e:
                logging.warning(f"{type}: Error in protocols histogram (without weights): {e}")

            try:
                
                # Text information
                plt.figure(figsize=(10, 9))
                plt.axis('off')
                text1 = f"Statistics for: {type.upper()}\n\n"
                text1 += f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n"

                # Total Packets and Flows
                text1 += f"**Total Packets** - Original vs Reduced Dataset:\n"
                text1 += f"   {stats_orig.total_packets} vs {stats.total_packets}\n"
                text1 += f"**Total Flows** - Original vs Reduced Dataset:\n"
                text1 += f"   {stats_orig.total_flows} vs {stats.total_flows}\n\n"

                # Earliest and Latest Timestamps
                text1 += f"**Earliest Timestamp** - Original vs Reduced Dataset:\n"
                text1 += f"   {earliest_str_orig} vs {earliest_str}\n"
                text1 += f"**Latest Timestamp** - Original vs Reduced Dataset:\n"
                text1 += f"   {latest_str_orig} vs {latest_str}\n\n"

                # # Reduction Percentage
                # text += f"**Reduction (%)**: {stats.reduction_percentage:.2f}\n"
                # Preserved Flows
                # text += f"**Preserved Flows (%)**: {stats.percentage_flows_preserved:.2f}\n\n"

                # Entropy Comparison (Original vs Reduced Dataset)
                text1 += f"**Protocol Entropy** - Original vs Reduced Dataset:\n"
                text1 += f"   {stats_orig.protocols_entropy:.4f} vs {stats.protocols_entropy:.4f}\n"

                text1 += f"**Weighted Protocol Entropy** - Original vs Reduced Dataset:\n"
                text1 += f"   {stats_orig.protocols_entropy:.4f} vs {stats.protocols_entropy_weights:.4f}\n\n"

                text1 += f"**Service Entropy** - Original vs Reduced Dataset:\n"
                text1 += f"   {stats_orig.services_entropy:.4f} vs {stats.services_entropy:.4f}\n"
                
                text1 += f"**Weighted Service Entropy** - Original vs Reduced Dataset:\n"
                text1 += f"   {stats_orig.services_entropy:.4f} vs {stats.services_entropy_weights:.4f}\n\n"

                text1 += f"**Source Subnet Entropy** - Original vs Reduced Dataset:\n"
                text1 += f"   {stats_orig.subnets_src_entropy:.4f} vs {stats.subnets_src_entropy:.4f}\n"
                
                text1 += f"**Weighted Source Subnet Entropy** - Original vs Reduced Dataset:\n"
                text1 += f"   {stats_orig.subnets_src_entropy:.4f} vs {stats.subntes_src_weights_entropy:.4f}\n\n"

                text1 += f"**Destination Subnet Entropy** - Original vs Reduced Dataset:\n"
                text1 += f"   {stats_orig.subnets_dst_entropy:.4f} vs {stats.subnets_dst_entropy:.4f}\n"

                text1 += f"**Weighted Destination Subnet Entropy** - Original vs Reduced Dataset:\n"
                text1 += f"   {stats_orig.subnets_dst_entropy:.4f} vs {stats.subnets_dst_weights_entropy:.4f}\n\n"

                plt.text(0.05, 0.95, text1, ha='left', va='top', wrap=True, fontsize=12, family='monospace')
                pdf.savefig()
                plt.close()
                
                # Page two
                plt.figure(figsize=(10, 9))
                plt.axis('off')
                text = ""
                
                # Unique Protocols, Subnets, and Services
                text += f"**Unique Protocols** - Original vs Reduced Dataset:\n"
                text += f"   {stats_orig.unique_protocol_cnt} vs {stats.unique_protocol_cnt}\n"

                text += f"**Unique Source Subnets** - Original vs Reduced Dataset:\n"
                text += f"   {stats_orig.unique_subnet_src_cnt} vs {stats.unique_subnet_src_cnt}\n"

                text += f"**Unique Destination Subnets** - Original vs Reduced Dataset:\n"
                text += f"   {stats_orig.unique_subnet_dst_cnt} vs {stats.unique_subnet_dst_cnt}\n"

                text += f"**Unique Services** - Original vs Reduced Dataset:\n"
                text += f"   {stats_orig.unique_service_cnt} vs {stats.unique_service_cnt}\n"


                # Displaying the text
                plt.text(0.05, 0.95, text, ha='left', va='top', wrap=True, fontsize=12, family='monospace')
                pdf.savefig()
                plt.close()
            except Exception as e:
                logging.warning(f"{type}: Error plotting text information: {e}")
            

