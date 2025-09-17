"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Base reduction class.
"""

import csv
import dpkt
import pandas as pd

from collections import deque
from typing import Optional
from abc import ABC, abstractmethod

class BaseReduction(ABC):
    """
    Base class for all reduction algorithms, implementing basic methods for handling the finish or reduction process.
    """
    def __init__(self, weights_file_path: Optional[str] = None, reduced_pcap_path: Optional[str] = None):
        """
        Base class for packet reduction. Handles writing sampled packets to a PCAP file and 
        writing weights to a CSV file.

        :param weights_file_path: Optional path to the output CSV file for weights.
        :param reduced_pcap_path: Optional path to the output PCAP file for reduced packets.
        """
        # Setup for PCAP file output
        if reduced_pcap_path is not None:
            try:
                self.reduced_pcap = open(reduced_pcap_path, 'wb')
                self.pcap_writer = dpkt.pcap.Writer(self.reduced_pcap)
            except Exception as e:
                raise RuntimeError(f"Failed to open output PCAP file '{reduced_pcap_path}': {e}")

        # Setup for weights CSV output
        if weights_file_path is not None:
            try:
                self.csvfile = open(weights_file_path, 'a', newline='')
                self.writer = csv.writer(self.csvfile)

                # Write header only if the file is new/empty
                if self.csvfile.tell() == 0:
                    self.writer.writerow(['Timestamp', 'Weight'])
            except Exception as e:
                raise RuntimeError(f"Failed to open weights CSV file '{weights_file_path}': {e}")

        self.sampled_pkt_weights = deque()
        self.sampled_pkt_ids = deque()
        self.pkt_id_to_sample = -1
        self.pkt_weight = 0

    def save_packet_and_weight(self, pkt: bytes, timestamp: float) -> None:
        """
        Save the sampled packet and its corresponding weight.

        :param pkt: The raw packet data.
        :param timestamp: The timestamp of the packet.
        """
        # Write packet and flush to file
        self.pcap_writer.writepkt(pkt, timestamp)
        self.reduced_pcap.flush()
        
        # Write the timestamp and weight to the CSV
        self.writer.writerow([timestamp, self.pkt_weight])

        # Prepare next sample ID and weight, if available
        try:
            self.pkt_id_to_sample = self.sampled_pkt_ids.popleft()
        except IndexError:
            self.pkt_id_to_sample = -1

        try:
            self.pkt_weight = self.sampled_pkt_weights.popleft()
        except IndexError:
            self.pkt_weight = 0

    def close_files(self) -> None:
        """
        Close the output files (PCAP and CSV) safely.
        """
        if self.reduced_pcap:
            self.reduced_pcap.close()
        if self.csvfile:
            self.csvfile.close()
            
    @abstractmethod
    def process_pkt_headers(self, pkt_headers: pd.DataFrame) -> pd.DataFrame:
        """
        Abstract method to be implemented by subclasses for processing packet headers.

        :param pkt_headers: DataFrame containing packet header data.
        """
        pass
