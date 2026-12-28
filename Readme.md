
## CTFuzzer

CTFuzzer is an automated web application reconnaissance and fuzzing tool designed to assist in solving Web CTF challenges.

#### Features

- Parses robots.txt and retrieve sitemap.xml
- Browses URLs, extracts links and comments from pages, find possible URLs in scripts
- Runs [WhatWeb](https://github.com/urbanadventurer/whatweb) and shows interesting HTTP headers
- Probes the target for supported HTTP methods
- Uses ffuf to fuzz GET, POST parameters and enumerate directories and files


#### Requirements

- Python 3
- Git
- [WhatWeb](https://github.com/urbanadventurer/WhatWeb)
- [ffuf](https://github.com/ffuf/ffuf)


#### Installation

```bash
# Clone the repository
git clone https://github.com/20100dbg/CTFuzzer.git
cd CTFuzzer

# Create a Python virtual environment
python3 -m venv venv

# Activate the virtual environment
source venv/bin/activate

# Install Python dependencies
pip install -r requirements.txt
```


#### Usage

```bash
# Scan a single target
python3 ctfuzzer.py http://example.com

# Use a file
python3 ctfuzzer.py -u urls.txt

```


#### Configure

```bash
# Set a delay (in ms) between two HTTP request
python3 ctfuzzer.py http://example.com -d 200

# Add discovered URLs to following scans
python3 main.py http://example.com -a

# Output to file
python3 main.py http://example.com -o results.txt
```

#### Todo
- Add verbose options: 0 = normal, 1 = add non-interesting things, stats, 2 = debug
- add proxy options
- build tests
- rename ffuf output filename, include url-encoded path