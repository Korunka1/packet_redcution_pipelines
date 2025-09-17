"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Class to handle histogram-related statictics.
"""

import pandas as pd
from collections import OrderedDict
import numpy as np

class HistogramUpdater:
    """
    Class for updating various histograms from packet headers,
    including packet length, TTL, protocol, and service histograms.
    """
    def __init__(self, pkt_lengths_bins, ttl_bins, service_bins, monitored_services, stats):
        """
        Initialize the HistogramUpdater with histogram bins and statistics storage.

        :param pkt_lengths_bins: Bin edges for packet length histogram.
        :param ttl_bins: Bin edges for TTL histogram.
        :param service_bins: Bin edges or categories for service histogram.
        :param monitored_services: List of services to be monitored.
        :param stats: A dictionary-like object of StatsData to store statistics about various reduction types.
        """
        self.pkt_lengths_hist_bins = pkt_lengths_bins
        self.ttl_hist_bins = ttl_bins
        self.service_hist_bins = service_bins
        self.monitored_services = monitored_services
        
        self.protocols_set = set()
        self.protocols_map = OrderedDict()
        
        self.stats = stats

    def update_hist_data(self, pkt_headers: pd.DataFrame, red_type_to_update: str, value_to_obtain: str) -> None: 
        """
        Update the histograms based on a specific column (length, ttl, or service).

        :param pkt_headers: DataFrame containing packet headers.
        :param red_type_to_update: Key to update in the stats dict.
        :param value_to_obtain: Field name to obtain and update histogram for (length/ttl/service).
        :return: None
        """
        if not isinstance(pkt_headers, pd.DataFrame) or value_to_obtain not in pkt_headers.columns:
            return  
        
        column_data = pkt_headers[value_to_obtain].values 
        if value_to_obtain == "service":
            mask = np.isin(column_data, self.service_hist_bins)
            column_data = column_data[mask]
            df = pkt_headers[["service", "length"]]
            df = df[mask]
        
        is_reduced = False
        if "weight" in pkt_headers.columns:
            weights = pkt_headers["weight"].astype(int).values
            if value_to_obtain == "service":
                weights = weights[mask]
                df['weight'] = weights
            is_reduced = True
        else:
            weights = np.ones(column_data.shape, dtype=int)
            if value_to_obtain == "service":
                df['weight'] = weights
        
        # Update normal histograms 
        if value_to_obtain == "length":
            self._update_pkt_lengths_hist(column_data, weights, red_type_to_update)
        elif value_to_obtain == "ttl":
            self._update_ttl_hist(column_data, weights, red_type_to_update)
            
        elif value_to_obtain == "service":
            self._update_service_hist(column_data, red_type_to_update, df, weights)
        else:
            return
            
        # Update normalized histograms if reduced
        if is_reduced:
            weights = np.ones(column_data.shape, dtype=int)
            if value_to_obtain == "service":
                df['weight'] = weights
                
            if value_to_obtain == "length":
               self._update_pkt_lengths_hist_norm(column_data, weights, red_type_to_update) 
            elif value_to_obtain == "ttl":
                self._update_ttl_hist_norm(column_data, weights, red_type_to_update)
            elif value_to_obtain == "service":
                self._update_service_hist_norm(column_data, red_type_to_update, df, weights)
       
    def update_hist_data_protocols(self, pkt_headers: pd.DataFrame, hist_to_update: str) -> None:
        """
        Update protocol histogram (including normalized).

        :param pkt_headers: DataFrame with packet headers containing "proto" and optionally "weight".
        :param hist_to_update: Key in stats dict to update.
        """
        if not isinstance(pkt_headers, pd.DataFrame) or "proto" not in pkt_headers.columns:
            raise ValueError("Invalid input: 'proto' column is required.")
        
        proto_column = pkt_headers["proto"].values 
        unique_protocols = np.unique(proto_column)
        self.protocols_set.update(unique_protocols)
        
        for proto in self.protocols_set:
            if proto not in self.protocols_map:
                self.protocols_map[proto] = len(self.protocols_map)
        
        # Map protocol values to their indices
        protocol_indices = np.array([self.protocols_map.get(proto, -1) for proto in proto_column])
        
        if "weight" in pkt_headers.columns:
            weights = pkt_headers["weight"].astype(int).values
        else:
            weights = np.ones(proto_column.shape, dtype=int)
            
        def map_protocol(proto):
            return self.protocols_map.get(proto, -1)

        # Apply np.vectorize to the map_protocol function
        protocol_indices = np.vectorize(map_protocol)(proto_column)
        
        hist, _ = np.histogram(protocol_indices, bins=np.arange(len(self.protocols_map) + 1), weights=weights)
       
        self.stats[hist_to_update].hist_protocols[:len(hist)] += hist
        
        if hist_to_update != "original":
            weights = np.ones(proto_column.shape, dtype=int)
            hist, _ = np.histogram(protocol_indices, bins=np.arange(len(self.protocols_map) + 1), weights=weights)
            self.stats[hist_to_update].hist_protocols_normalized[:len(hist)] += hist
            
    def _update_pkt_lengths_hist(self, column_data: np.ndarray, weights: np.ndarray, red_type_to_update: str) -> None:
        """Update raw packet lengths histogram."""
        hist, _ = np.histogram(column_data, bins=self.pkt_lengths_hist_bins, weights=weights)
    
        if self.stats[red_type_to_update].hist_pkt_lengths.shape[0] == 0:
            self.stats[red_type_to_update].hist_pkt_lengths = np.zeros_like(hist)
            
        self.stats[red_type_to_update].hist_pkt_lengths += hist
        
    def _update_pkt_lengths_hist_norm(self, column_data: np.ndarray, weights: np.ndarray, red_type_to_update: str) -> None:
        """Update normalized packet lengths histogram."""
        hist, _ = np.histogram(column_data, bins=self.pkt_lengths_hist_bins, weights=weights)
            
        if self.stats[red_type_to_update].hist_pkt_lengths_normalized.shape[0] == 0:
            self.stats[red_type_to_update].hist_pkt_lengths_normalized = np.zeros_like(hist)
            
        self.stats[red_type_to_update].hist_pkt_lengths_normalized += hist
        
    def _update_ttl_hist(self, column_data: np.ndarray, weights: np.ndarray, red_type_to_update: str) -> None:
        """Update TTL histogram."""
        hist, _ = np.histogram(column_data, bins=self.ttl_hist_bins, weights=weights)
        
        if self.stats[red_type_to_update].hist_ttl.shape[0] == 0:
            self.stats[red_type_to_update].hist_ttl = np.zeros_like(hist)
            
        self.stats[red_type_to_update].hist_ttl += hist
    
    def _update_ttl_hist_norm(self, column_data: np.ndarray, weights: np.ndarray, red_type_to_update: str) -> None:
        """Update normalized TTL histogram."""
        hist, _ = np.histogram(column_data, bins=self.ttl_hist_bins, weights=weights)
            
        if self.stats[red_type_to_update].hist_ttl_normalized.shape[0] == 0:
            self.stats[red_type_to_update].hist_ttl_normalized = np.zeros_like(hist)
            
        self.stats[red_type_to_update].hist_ttl_normalized += hist        
        
    def _update_service_hist(self, column_data: np.ndarray, red_type_to_update: str, df: pd.DataFrame, weights: np.ndarray) -> None:
        """Update service histogram and associated packet lengths."""
        hist, _ = np.histogram(column_data, bins=self.service_hist_bins, weights=weights)
        
        if self.stats[red_type_to_update].hist_services.shape[0] == 0:
            self.stats[red_type_to_update].hist_services = np.zeros_like(hist)
            
        self.stats[red_type_to_update].hist_services += hist
        
        grouped = df.groupby('service')
        
        for service, group in grouped:
            weights = group['weight'].values
            hist, _ = np.histogram(group["length"].values, bins=self.pkt_lengths_hist_bins, weights=weights)
            
            if self.stats[red_type_to_update].hist_pkt_lengths_services[service].shape[0] == 0:
                self.stats[red_type_to_update].hist_pkt_lengths_services[service] = np.zeros_like(hist)
            
            self.stats[red_type_to_update].hist_pkt_lengths_services[service] += hist
            
    def _update_service_hist_norm(self, column_data: np.ndarray, red_type_to_update: str, df: pd.DataFrame, weights: np.ndarray) -> None:
        """Update normalized service histogram and associated packet lengths."""
        hist, _ = np.histogram(column_data, bins=self.service_hist_bins, weights=weights)
        
        if self.stats[red_type_to_update].hist_services_normalized.shape[0] == 0:
            self.stats[red_type_to_update].hist_services_normalized = np.zeros_like(hist)
            
        self.stats[red_type_to_update].hist_services_normalized += hist
        
        grouped = df.groupby('service')
    
        for service, group in grouped:
            weights = group['weight'].values
            hist, _ = np.histogram(group["length"].values, bins=self.pkt_lengths_hist_bins, weights=weights)
            
            if self.stats[red_type_to_update].hist_pkt_lengths_services_normalized[service].shape[0] == 0:
                self.stats[red_type_to_update].hist_pkt_lengths_services_normalized[service] = np.zeros_like(hist)
            
            self.stats[red_type_to_update].hist_pkt_lengths_services_normalized[service] += hist