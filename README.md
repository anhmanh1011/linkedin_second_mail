# LinkedIn Secondary Email Finder

A Python tool for researching LinkedIn's password reset API flow and reCAPTCHA challenge handling.

## Features

- Multi-threaded email processing
- reCAPTCHA V2 solving via CapSolver or Omocaptcha
- Proxy support for requests
- Detailed logging and debug output
- Thread-safe file operations
- Secure configuration via environment variables

## Requirements

- Python 3.8+
- Dependencies listed in `requirements.txt`

## Installation

```bash
pip install -r requirements.txt
```

## Configuration

1. Copy the example environment file:
```bash
cp .env.example .env
```

2. Edit `.env` with your configuration:

| Variable | Description | Default |
|----------|-------------|---------|
| `PROXY` | HTTP proxy URL (format: `http://user:pass@host:port`) | - |
| `CAPTCHA_SOLVER` | Captcha solver to use: `capsolver` or `omocaptcha` | `capsolver` |
| `CAPSOLVER_API_KEY` | CapSolver API key (get from https://dashboard.capsolver.com/) | - |
| `OMOCAPTCHA_API_KEY` | Omocaptcha API key (fallback solver) | - |
| `MAX_THREADS` | Number of concurrent threads | `30` |
| `CAPTCHA_POLL_INTERVAL` | Polling interval in seconds | `2` |
| `CAPTCHA_MAX_WAIT` | Maximum wait time for captcha in seconds | `120` |

### File Locations

All input/output files are stored in the project directory:

| File | Description |
|------|-------------|
| `emails.txt` | Input file containing emails (one per line) |
| `success.txt` | Output file for successful results |
| `failed.txt` | Output file for failed attempts |
| `debug/` | Directory for debug logs and HTML dumps |

## Usage

1. Create your input file:
```bash
echo "test@example.com" > emails.txt
```

2. Run the script:
```bash
python main.py
```

## Output Format

### Success File (`success.txt`)
```
input_email,masked_option1,masked_option2,...
```

### Failed File (`failed.txt`)
```
input_email
```

## Project Structure

```
linkedin_second_mail/
├── main.py              # Main script
├── requirements.txt     # Python dependencies
├── .env.example         # Example environment configuration
├── .env                 # Your local configuration (git-ignored)
├── emails.txt           # Input emails (git-ignored)
├── success.txt          # Success output (git-ignored)
├── failed.txt           # Failed output (git-ignored)
├── debug/               # Debug logs (git-ignored)
├── README.md            # This file
└── .gitignore           # Git ignore rules
```

## Security

- All sensitive credentials (API keys, proxy) are stored in `.env` file
- `.env` file is git-ignored and never committed
- Use `.env.example` as a template for configuration

## Disclaimer

This tool is intended for security research and educational purposes only. Use responsibly and in compliance with applicable laws and LinkedIn's terms of service.

## License

For research purposes only.
