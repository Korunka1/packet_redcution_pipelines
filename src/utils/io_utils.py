"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Utility.
"""


import os
import shutil
import logging
                
def delete_temp_directories(output_dir: str) -> None:
    """
    Deletes the temporary 'temp' directory located inside the given output directory.

    :param output_dir (str): Path to the directory where 'temp' subdirectory might exist.
    """
    temp_path = os.path.join(output_dir, 'temp')
    if os.path.exists(temp_path):
        try:
            shutil.rmtree(temp_path)
        except Exception as e:
            logging.error(f"[ERROR] Failed to delete temporary directory '{temp_path}': {e}") 