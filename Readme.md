
## CTFuzzer

CTFuzzer is an automated web application reconnaissance and fuzzing tool designed to assist in solving Web CTF challenges.

#### Features

CTFuzzer combines several web reconnaissance and fuzzing techniques:

1. URL Discovery

- Retrieves paths, endpoints and comments from robots.txt.
- Retrieve and displays plain sitemap.xml
- Recursively browses discovered URLs to identify additional endpoints.
- Extracts URLs from JavaScript files.
- Searches HTML source code for comments.
- Optionally adds discovered URLs to subsequent scans.

2. Web Technology Fingerprinting

- Runs [WhatWeb](https://github.com/urbanadventurer/whatweb) 

3. HTTP Method Enumeration

- Probes the target for supported HTTP methods.

4. Directory/file and parameter fuzzing

- Uses ffuf to fuzz GET and POST parameters.
- Uses ffuf to enumerate hidden directories and files.


#### Requirements

Before installing PROJECT_NAME, make sure you have:

- Python 3
- Git
- [WhatWeb](https://github.com/urbanadventurer/WhatWeb)
- [ffuf](https://github.com/ffuf/ffuf)


#### Installation

1. Clone the repository

```bash
git clone https://github.com/20100dbg/CTFuzzer.git
cd CTFuzzer
```

2. Create a Python virtual environment

```bash
python3 -m venv venv
```

3. Activate the virtual environment
```bash
source venv/bin/activate
```

4. Install Python dependencies

```bash
pip install -r requirements.txt
```


#### Usage

CTFuzzer accepts a target URL or a file containing multiple URLs.

Basic usage

Scan a single target:

```bash
# Scan a single target
python3 ctfuzzer.py http://example.com

# Use a file
python3 ctfuzzer.py -u urls.txt

```


**Configure**

Set the delay between two requests in milliseconds:

```bash
# Set a delay (in ms) between two HTTP request
python3 ctfuzzer.py http://example.com -d 200

# Add discovered URLs to following scans
python3 main.py http://example.com -a

# Output to file
python3 main.py http://example.com -o results.txt
```
