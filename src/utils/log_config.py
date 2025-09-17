"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Logging setup.
"""

import logging
import os

def setup_logger(output_dir: str):
    log_path = os.path.join(output_dir, "log_info.log")
    logging.basicConfig(
        level=logging.INFO,  
        format='[%(asctime)s] [%(levelname)s] %(message)s',
        handlers=[
            logging.FileHandler(log_path, mode='a'),
        ]
    )

