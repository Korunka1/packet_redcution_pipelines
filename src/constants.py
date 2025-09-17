"""
Author(s): Veronika Krobotova <xkrobo03@stud.fit.vut.cz >

Copyright: (C) 2024-2025 CESNET, z.s.p.o.

Constants.
"""

import numpy as np

# Special placeholder values for ports
DYNAMIC_PORT = 65535
NO_PORT = 65534
NO_PORT_ICMP = 65533

# Number of packets considered per flow in reduction algorithms
NUM_PKTS_PER_FLOW = 4

# Max number of distinct protocols to be tracked/analyzed
MAX_PROTOCOLS = 30

# Common service ports that are frequently used in network traffic
COMMON_PORTS = {
    1025, 1080, 1194, 1214, 1241, 1311, 1337, 1589, 1701, 1720, 1723, 
    1725, 1741, 1755, 1812, 1813, 1863, 1900, 1985, 2000, 2002, 2049, 
    2082, 2083, 2100, 2222, 2302, 2483, 2484, 2745, 2967, 3050, 3074, 
    3127, 3128, 3222, 3260, 3306, 3389, 3689, 3690, 3724, 3784, 3785, 
    4333, 4444, 4500, 4664, 4672, 4899, 5000, 5001, 5004, 5005, 5050, 
    5060, 5061, 5190, 5222, 5223, 5353, 5432, 5554, 5631, 5632, 5800, 
    5900, 5999, 6000, 6001, 6112, 6129, 6257, 6346, 6347, 6379, 6500, 
    6566, 6588, 6665, 6669, 6679, 6697, 6699, 6881, 6999, 6891, 6901, 
    6970, 7000, 7001, 7199, 7648, 7649, 8000, 8080, 8086, 8087, 8118, 
    8200, 8222, 8500, 8767, 8866, 9042, 9100, 9101, 9103, 9119, 9800, 
    9898, 9999, 10000, 10161, 10162, 10113, 10114, 10115, 10116, 11371, 
    12345, 13720, 13721, 14567, 15118, 19226, 19638, 20000, 24800, 25999, 
    27015, 27017, 27374, 28960, 31337, 33434
}

# Supported types of reduction algorithms.
# Used for validation and argument parsing.
avail_red_types = ['uniform', 'services', 'subnets', 'ips', 'clusters']

