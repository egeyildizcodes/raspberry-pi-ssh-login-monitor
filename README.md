# Raspberry Pi SSH Login Monitor

A Python-based security monitoring tool for Raspberry Pi that analyzes SSH login activity from auth logs.

## Features

- Detects failed SSH login attempts
- Detects successful SSH logins
- Detects invalid username attempts
- Identifies suspicious IP addresses
- Generates a JSON security report
- Provides IP-based event timeline
- Works with Raspberry Pi auth logs

## Use Cases

- Monitoring SSH brute-force activity
- Reviewing login attempts on Raspberry Pi
- Building a lightweight defensive security tool
- Learning log analysis and incident triage basics

## Project Structure

- `main.py` -> main log analysis program
- `sample_auth.log` -> sample Raspberry Pi auth log file
- `report.json` -> generated report file
- `requirements.txt` -> dependencies
- `README.md` -> project documentation

## Run

```bash
python main.py