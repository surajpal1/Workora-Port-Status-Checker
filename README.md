# Port Check – TCP Port Status Checker

A Python command-line tool that checks TCP ports on a computer and identifies whether they are open, closed, or filtered. It also reads service banners, checks multiple ports simultaneously, and saves scan results in a log file.

**Built for:** Workora Cyber Security Internship – Task 2

## Project Features

- Accepts individual ports, comma-separated ports, and port ranges.
- Validates port numbers and handles invalid input.
- Identifies whether the target belongs to this computer, local network, or internet.
- Requests permission before scanning internet addresses.
- Uses TCP socket connections to check port status.
- Supports multithreading to scan multiple ports simultaneously.
- Identifies Open, Closed, Filtered, and Error states.
- Grabs service banners from open ports.
- Cleans banners to make output safe and readable.
- Saves scan details, timestamps, settings, and results in a log file.

## Technologies Used

- Python 3.10+
- Socket Programming
- ThreadPoolExecutor
- IP Address Handling
- TCP Networking

## Project Structure

```text
starter/
│
├── scanner.py
├── portcheck.py
├── practice_server.py
├── check.py
├── README.md
└── scan-log.txt
```

## How to Run

**1. Requirements**

Install Python 3.10 or newer.

**2. Start practice services**

```bash
python practice_server.py
```

Keep this terminal running.

**3. Run the port scanner**

Open a second terminal:

```bash
python portcheck.py 127.0.0.1 --ports 6100-6110 --banner --log scan-log.txt
```

**4. Run automated tests**

```bash
python check.py
```

## Testing Results

**Automated Testing: 16/16 Checks Passed**

The following functionality was successfully tested:

- Port parsing and validation.
- IP address resolution.
- TCP connection and port status detection.
- Multithreaded scanning.
- Banner grabbing and cleaning.
- Scan logging.
- Command-line scanning and internet permission handling.

**Manual Testing**

Tested the scanner using five local practice services running on 127.0.0.1.

Scan results:

| Result | Count |
|---|---:|
| Open | 5 |
| Closed | 6 |
| Filtered | 0 |
| Errors | 0 |

Total ports scanned: 11

Scan duration: Approximately 2 seconds.

## Screenshots

Add your screenshots in this section:

1. `screenshot.png` – Port scanner execution.
2. `tests.png` – All 16 automated checks passed.
3. `scan-log.png` – Successful scan and log generation.

## Responsible Use

This tool is intended for educational and authorized security testing only. Scan only your own computer, practice environments, or systems where you have written permission.

The included practice services listen only on localhost (127.0.0.1).

## What I Learned

Through this project, I learned how TCP socket programming works and how to identify open, closed, and filtered ports. I also learned about multithreading, IP address resolution, banner grabbing, and saving scan results into log files.

One challenging part was understanding TCP connection errors and implementing multithreading correctly. I successfully completed all 16 automated checks and tested the scanner using five local practice services.

## Author

**Suraj Pal**

Cyber Security Intern

Workora Cyber Security – Task 2