# AI SOC Copilot

## Installation

### Requirements

```
python3
python3-pip
venv
```

### From source

Clone the repository:

```
git clone https://github.com/lapointek/ai-soc-copilot
```

## Usage

### Create python virtual environment

```
cd ai-soc-copilot
python -m venv .venv
source .venv/bin/activate
```

## Environment configuration

Create a .env file in project root

```
touch .env
```

Open the file in a text editor and add the following environment variables:

```
INDEXER_URL="https://your-indexer-ip:9200"
USERNAME="your_indexer_username"
PASSWORD="your_indexer_password"
INDEXER_VERIFY_TLS="False"
```

## Run

Execute from project root

```
python3 collector.py
```
