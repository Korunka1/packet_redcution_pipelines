"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Main script.
"""

import os
import logging
from datetime import datetime

from utils.log_config import setup_logger
from cl_args_parser import parse_arguments
from pcap_processor import PcapProcessor
from utils.io_utils import delete_temp_directories

if __name__ == "__main__":
    start_all = datetime.now()
    args = parse_arguments()
    
    output_dir = args.output_dir
    os.makedirs(output_dir, exist_ok=True)
    
    setup_logger(output_dir)
    try:
        processor = PcapProcessor(output_dir, args)
        processor.process_folder()
        # Clean up temporary intermediate files
        delete_temp_directories(output_dir)

        end_all = datetime.now()
        logging.info(f"Total time taken: {end_all - start_all}")

    except ValueError as e:
        logging.error(f"ValueError occurred: {e}")

    except FileNotFoundError as e:
        logging.error(f"FileNotFoundError: {e}")

    except Exception as e:
        logging.error(f"Unexpected error occurred: {e}")