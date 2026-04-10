# LinkedIn Secondary Email Finder

A Python tool for researching LinkedIn's password reset API flow and reCAPTCHA challenge handling.

## Features

- Multi-threaded email processing
- reCAPTCHA V2 solving via CapSolver or Omocaptcha
- Proxy support for requests
- Detailed logging and debug output
- Thread-safe file operations

## Requirements

- Python 3.8+
- Dependencies listed in `requirements.txt`

## Installation

```bash
pip install -r requirements.txt
```

## Configuration

Edit the following variables in `main.py`:

| Variable | Description |
|----------|-------------|
| `INPUT_FILE` | Path to input file containing emails (one per line) |
| `SUCCESS_FILE` | Path to output file for successful results |
| `FAILED_FILE` | Path to output file for failed attempts |
| `DEBUG_DIR` | Directory for debug logs and HTML dumps |
| `MAX_THREADS` | Number of concurrent threads (default: 30) |
| `PROXY` | HTTP proxy URL (format: `http://user:pass@host:port`) |
| `CAPTCHA_SOLVER` | Captcha solver to use: `capsolver` or `omocaptcha` |

### Captcha Solver API Keys

You need to configure at least one captcha solver:

- **CapSolver** (recommended): Set `CAPSOLVER_API_KEY`
- **Omocaptcha** (fallback): Set `OMOCAPTCHA_API_KEY`

## Usage

```bash
python main.py
```

## Output Format

### Success File
```
input_email,masked_option1,masked_option2,...
```

### Failed File
```
input_email
```

## Project Structure

```
linkedin_second_mail/
├── main.py              # Main script
├── requirements.txt     # Python dependencies
├── README.md           # This file
└── .gitignore          # Git ignore rules
```

## Disclaimer

This tool is intended for security research and educational purposes only. Use responsibly and in compliance with applicable laws and LinkedIn's terms of service.

## License

For research purposes only.
