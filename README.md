# Pcap reduction algorithms

The program contains five different algorithms that can be used for packet reduction in `.pcap` files. The different algorithms work with different sampling approaches and target either individual packets or entire flows:

- **Uniform** - Reduce packets by random sampling with the same probability for each packet.

- **Service-based** - Reduce packets by random sampling where the probability of selection is based on the representation of the service (assigned based on destination port) in the entire dataset.

- **Subnet-based** - Packet reduction by random sampling with probability dependent on a combination of the service used, the source subnet, and the packet length.

- **Cluster-based** - Reducing flows by random sampling. Flows are first divided into clusters using the DBSCAN algorithm. Then, flows are selected from each cluster with probability corresponding to the proportional representation of the cluster within the entire dataset.

- **Active IPs** - Reduction of flows based on the activity of source IP addresses. Flows are first partitioned by service, and then only flows belonging to the most active N source IP addresses are sampled. The sampling probability is again weighted by the representation of each service in the dataset.

Additionally, each reduction algorithm generates a CSV file containing the weights of the packets in reduced PCAP file, as well as a PDF file containing information about the reduction.


## Requirements

### Enviroment
Python 3.9.21

### Libraries
Can be installed using 
`pip install -r requirements.txt`.

## Usage
 ` main.py [-h] --input_dir INPUT_DIR --target_pkts TARGET_PKTS [--reduction_alg_type REDUCTION_ALG_TYPE] [--reduce_all_at_once] [--min_repr MIN_REPR] [--low_sampling_prob LOW_SAMPLING_PROB]
                [--output_dir OUTPUT_DIR] ` 


### Mandatory arguments:
- `--input_dir INPUT_DIR, -i INPUT_DIR`  
  Name of the directory containing `.pcap` files intended for reduction.

- `--target_pkts TARGET_PKTS, -t TARGET_PKTS`  
  Target number of packets that should be present in the resulting reduced pcap file. This is the desired number of packets after applying the sampling and reduction process to all pcap files in the folder specified by the `--input_dir` parameter.

### Optional Arguments:

- `-h, --help`  
  Show this help message and exit.

- `--reduction_alg_type REDUCTION_ALG_TYPE, -r REDUCTION_ALG_TYPE`  
  Comma-separated list of reduction algorithms to apply (options: `uniform`, `services`, `subnets`, `ips`, `clusters`). If not specified, all reductions will be applied.

- `--reduce_all_at_once, -a`  
  If set, all packets from all `.pcap` files in the `input_dir` will be loaded into memory and reduced together.

- `--min_repr MIN_REPR, -mr MIN_REPR`  
  Minimum percentage (0 - 100) that a service or cluster must represent in the original dataset to be sampled with the standard probability. Services below this threshold will be sampled with a lower probability. A single value or multiple comma-separated values corresponding to each reduction algorithm specified with `--reduction_alg_type` can be passed. If Uniform reduction is included, a placeholder value must still be provided for it, even though it does not use this parameter.

- `--low_sampling_prob LOW_SAMPLING_PROB, -lsprob LOW_SAMPLING_PROB`  
  Sampling probability (between 0.0 and 1.0) for services and clusters that do not meet the minimum required representation (specified by the `--min_repr` parameter) in the original dataset.

- `--output_dir OUTPUT_DIR, -o OUTPUT_DIR`  
  Directory where the reduced pcap files and logs will be saved. Default is `./output`.

## Output directory structure (--output_dir)
After the program is successfully run, the output files are saved to the specified directory (using the --output_dir parameter, the default is ./output). The output directory structure is as follows:
```
+-- output
| +--log_info.log
| +--reduced_pcap
|   +--<reduction_type>.pcap
| +--report
|   +--report_<redution_type>.pdf
| +--weights
|   +--packet_weights_<redution_type>.csv
```
Where:

- `<reduction_type>` refers to the selected packet reduction algorithm (e.g., uniform, services, etc.).

### Folder and File Descriptions:
- `log_info.log` – General log file containing runtime information and potential warnings or errors.

- `reduced_pcap/` – Contains reduced `.pcap` files generated using the selected reduction algorithms.

- `report/` – Contains summary `.pdf` reports for each reduction type.

- `weights/` – Contains `.csv` files with packet weight values assigned during the reduction process.

## Examples of usage
```
python src/main.py --input_dir=/data/test_pcap/ --target_pkts=1000

python src/main.py --i=/data/test_pcap/ --t=1000 -r=uniform,services

python src/main.py --input_dir=/data/test_pcap/ --min_repr=50.5 --low_sampling_prob=0.9 --target_pkts=1000  --output_dir=./output2 --reduce_all_at_once
```
## Running Tests
To ensure the program works as expected, you can run the tests included in the `tests` folder using `pytest tests`. 

## Known Issues
- Very large `.pcap` files may consume significant memory.
- Currently supports only `.pcap` format (not `.pcapng`).

## Author
Veronika Krobotova  
vercakro@email.cz
Faculty of Information Technology, Brno University of Technology