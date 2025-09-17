"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Command line arguments parsing and validation.
"""

import argparse
from constants import avail_red_types
from typing import Union, List

def check_probability(value: str) -> float:
    """
    Ensures the given value is a float between 0.0 and 1.0 (inclusive).
    Raises an error if not.
    """
    try:
        fvalue = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"Value must be a number between 0.0 and 1.0, but got '{value}'.")

    if not 0.0 <= fvalue <= 1.0:
        raise argparse.ArgumentTypeError(f"Value must be between 0.0 and 1.0, but got {value}.")
    return fvalue

def check_min_repr(value_to_check: str) -> Union[float, List[float]]:
    """
    Accepts either a single float (0-100) or a comma-separated list of floats.
    Ensures all are within 0-100.
    """
    values = value_to_check.split(',')

    try:
        float_values = [float(v) for v in values]
    except ValueError:
        raise argparse.ArgumentTypeError(f"All values must be numbers between 0 and 100, got '{value_to_check}'.")

    for v in float_values:
        if not 0.0 <= v <= 100.0:
            raise argparse.ArgumentTypeError(f"Each value must be between 0 and 100, got {v}.")

    return float_values[0] if len(float_values) == 1 else float_values

def check_positive(value_to_check: str) -> int:
    """
    Ensures the given value is a positive integer.
    """
    int_value = int(value_to_check)
    if int_value <= 0:
        raise argparse.ArgumentTypeError(f"Value must be a positive integer, but got {value_to_check}.")
    return int_value

def validate_reduction_type(value_to_check: str) -> list[str]:
    """
    Parses a comma-separated list of reduction algorithm types.
    Verifies that each specified type exists in the available reduction types.
    """
    selected_reductions = value_to_check.split(',')
    
    # Identify any invalid entries
    invalid_reductions = [reduction for reduction in selected_reductions if reduction not in avail_red_types]
    
    if invalid_reductions:
        raise argparse.ArgumentTypeError(
            f"Invalid reduction types specified: {', '.join(invalid_reductions)}. Valid types are: {', '.join(avail_red_types)}."
        )
    
    return selected_reductions

def parse_arguments() -> argparse.Namespace:
    """
    Parses command-line arguments used for packet reduction.
    Allows selection of reduction algorithms, sampling configuration,
    and whether to process files together or individually.
    """
    parser = argparse.ArgumentParser(description="Reduce packet data using a specific algorithm.")
    
    # Optional: Choose one or more reduction algorithms (defaults to all)
    parser.add_argument( 
        '--reduction_alg_type', '-r',
        type=validate_reduction_type,
        required=False,
        default=','.join(avail_red_types), 
        help=f"Comma-separated list of reduction algorithms to apply (options: {', '.join(avail_red_types)}). If not specified, all reductions will be applied."
    )
    
    # Required: Input folder containing .pcap files
    parser.add_argument(
        '--input_dir', '-i',
        type=str,
        required=True,
        help="Name of the directory containing .pcap files intended for reduction."
    )
    
    # Optional: Process all pcap files at once (combined) instead of one-by-one
    parser.add_argument(
        '--reduce_all_at_once', '-a',
        action='store_true',
        help="If set, all packets from all .pcap files in input_dir will be loaded into memory and reduced together."
    )
    
    # Optional: Threshold to separate major/minor services (percentage)
    parser.add_argument(
        '--min_repr', '-mr',
        type=check_min_repr,
        required=False,
        default=0,
        help=(
            "Minimum percentage (0 - 100) that a service or cluster must represent in the original dataset "
            "to be sampled with the standard probability. "
            "You can pass a single value or multiple comma-separated values "
            "corresponding to each reduction algorithm specified with '--reduction_alg_type'. "
            "If Uniform reduction is included, a placeholder value must still be provided for it, "
            "even though it does not use this parameter."
        )
    )
    
    # Optional: Sampling probability for low-representation services/clusters
    parser.add_argument(
        '--low_sampling_prob', '-lsprob',
        type=check_probability,
        required=False,
        default=1,
        help="Sampling probability (between 0.0 and 1.0) for services and clusters that do not meet "
            "the minimum required representation (specified by '--min_repr' parameter) in the original dataset."
    )
    
    # Required: Target number of packets after reduction
    parser.add_argument(
        '--target_pkts', '-t',
        type=check_positive,
        required=True,
        help="Target number of packets that should be present in the resulting reduced pcap file. "
            "This is the desired number of packets after applying the sampling and reduction process to all pcap files "
            "in the folder specified by the --input_dir parameter."
    )
    
    # Optional: Output folder for reduced .pcap files and logs
    parser.add_argument(
        '--output_dir', '-o',
        type=str,
        required=False,
        default="./output", 
        help="Directory where the reduced pcap files and logs will be saved. Default is './output'."
    )
    
    args = parser.parse_args()

    reduction_count = len(args.reduction_alg_type)

    if isinstance(args.min_repr, list):
        if len(args.min_repr) != reduction_count:
            raise ValueError(
                f"--min_repr must have the same number of values as --reduction_alg_type "
                f"({reduction_count} expected, got {len(args.min_repr)})."
            )
        args.min_repr_per_alg = args.min_repr
    else:
        # Broadcast the single value to all reduction algorithms
        args.min_repr_per_alg = [args.min_repr] * reduction_count

    return args