# LogMind AI

LogMind AI is an offline-first command-line tool for parsing application and server logs, grouping repeated errors, checking timestamped activity for unusual bursts, and exporting a local report. It uses deterministic rules for repeated issues and spikes, and a separate scikit-learn Isolation Forest for unsupervised anomaly scoring. Those scores are signals for investigation, not predictions or proof of root cause.

## Requirements

- Python 3.12
- Windows, macOS, or Linux
- Internet access (or a local package cache) is needed to install dependencies; runtime analysis runs locally

## Install

Open a terminal in the `LogMind-AI` folder. Create a virtual environment and install dependencies with Python 3.12. On Windows:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

On macOS/Linux, create and use an environment if one is not already present:

```bash
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
```

No API key or external AI service is needed or configured. Dashboard uploads are sent only to the local server; log data is not transmitted to an external service or executed.

## Web dashboard

A local web dashboard is available through FastAPI. It keeps the original CLI intact and adds a dark-themed UI for upload, analysis, history, and reports.

Start the dashboard from the project folder:

```powershell
.\.venv\Scripts\python.exe -m uvicorn web_app:app --host 127.0.0.1 --port 8000
```

On macOS/Linux, use:

```bash
.venv/bin/python -m uvicorn web_app:app --host 127.0.0.1 --port 8000
```

Then open:

```text
http://127.0.0.1:8000
```

The dashboard provides:

- upload and analyze local `.log` or `.txt` files
- view the latest summary and severity bars
- browse analysis history
- download generated JSON, CSV, and TXT reports
- keep the existing CLI and ML pipeline in place

Dashboard uploads are limited to 10 MiB per file. The CLI accepts files up to 250 MiB, subject to available memory during analysis.

Use `Ctrl+C` in the terminal to stop the dashboard server.

## Analyze logs

From the `LogMind-AI` folder:

```powershell
.\.venv\Scripts\python.exe main.py analyze sample_logs\sample.log
.\.venv\Scripts\python.exe main.py analyze sample_logs\sample.log --format json
.\.venv\Scripts\python.exe main.py analyze sample_logs\sample.log --format csv
.\.venv\Scripts\python.exe main.py analyze sample_logs\sample.log --format txt
```

On macOS/Linux, use `.venv/bin/python` instead of `.\.venv\Scripts\python.exe` in the examples.

Each run creates a uniquely named report in `reports/` and stores a summary row in `reports/logmind_history.sqlite3`. Choose another output location or database with `--reports-dir PATH` and `--db PATH`. Reports are not overwritten. The default TXT report is readable in a terminal or editor; JSON includes the analysis structure and sanitized entries; CSV contains one row per entry and an ML anomaly marker.

## History and monitoring

```powershell
.\.venv\Scripts\python.exe main.py history
.\.venv\Scripts\python.exe main.py history --limit 5
.\.venv\Scripts\python.exe main.py monitor sample_logs\sample.log
.\.venv\Scripts\python.exe main.py monitor sample_logs\sample.log --interval 2
```

History stores the source filename, report path, and summary counts, not a second copy of log entries. Monitor is a read-only poller: it skips complete lines already present at startup, then prints complete appended WARNING, ERROR, and CRITICAL lines; common credential values are masked. A partial line already present at startup is held until its line ending arrives and then processed. Stop monitoring with `Ctrl+C`. It does not reliably detect replacement/rotation when the replacement file is at least as large as the old file, follow multiple files, or write a report.

## What the analysis means

- Parsing recognizes INFO, DEBUG, WARNING/WARN, ERROR, and CRITICAL/FATAL prefixes and common ISO-like timestamps. Other lines are retained as UNKNOWN severity. Invalid timestamp-shaped prefixes are counted as malformed.
- Repeated errors are grouped using normalized message text (numbers, quoted values, IP addresses, and UUIDs are generalized). Example messages in reports have common credential patterns redacted.
- Error frequency is computed from timestamped ERROR/CRITICAL entries. Five-minute ERROR/CRITICAL counts above a robust median/MAD baseline are reported as rule-based spikes; INFO-only traffic bursts are not classified as error spikes. A spike is a review signal, not proof of an incident.
- Isolation Forest uses severity, normalized-message frequency, and five-minute window counts. Fewer than 10 entries skip model fitting. The returned score and flag are unsupervised and can include false positives or miss real incidents.
- ML quality has not been quantitatively validated: there is no labelled evaluation dataset, and no accuracy, precision, or recall claim is made.
- Recommendations cite the observed count, time window, example, or line numbers. They are troubleshooting hypotheses; confirm them using service metrics, deployment history, and related logs.

## Architecture

```text
main.py (argparse CLI)
  -> parser.py (line-by-line local file reading; parsing and redaction)
  -> analyzer.py (counts, normalized repeated errors, timestamped error-spike rules)
  -> anomaly_detector.py (optional Isolation Forest result, separate from rules)
  -> recommendations.py (deterministic evidence-linked next steps)
  -> report.py (unique JSON / CSV / TXT exports)
  -> database.py (SQLite summary history)
```

`monitor.py` separately follows appended content without modifying the source file. Unit tests use only temporary files and temporary SQLite databases, so tests do not alter the sample log or create reports in the project directory.

## Tests

Run the complete test suite from this folder:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

The tests cover normal and unstructured entries, malformed timestamps, empty and missing files, severity aliases and counts, repeated-error grouping including unit-bearing numbers, error spikes versus INFO-only bursts, insufficient and sufficient ML data, credential redaction, monitor append/partial-line behavior, each report format, and SQLite history.

Example output for the supplied sample log (the generated report filename and ML anomaly count can vary by dependency version):

```text
Analyzed 25 entries from sample.log
Severity counts: {'CRITICAL': 1, 'ERROR': 7, 'WARNING': 1, 'INFO': 14, 'DEBUG': 1, 'UNKNOWN': 1}
Repeated issue groups: 2; rule-based flags: 3
ML status: completed (... unusual entries flagged)
Report: ...\reports\sample_<unique-id>.txt
History record: <id>
```

## Safety and limitations

- Only `.log` and `.txt` inputs are accepted. CLI files are limited to 250 MiB; dashboard uploads are limited to 10 MiB. Input is read line by line and decoded as UTF-8 with replacement for invalid bytes, but parsed entries are retained in memory for analysis and report generation; large inputs therefore require memory proportional to their parsed contents. Log contents are never evaluated as code.
- Credential masking covers common key/value labels and Bearer tokens. It is heuristic, cannot recognize every secret format, and is not a substitute for reviewing reports before sharing them.
- Reports may contain sanitized log messages and line numbers. Keep the local `reports/` directory private and check output before sharing. Generated report files and the SQLite database are ignored by Git.
- No LLM integration or external transmission exists in this implementation. Natural-language recommendations are deterministic templates, not an AI diagnosis. The tool analyzes logs; its output is not proof of a security incident.
- Timestamp spike detection assumes timestamps in the input are comparable and uses fixed five-minute buckets. Mixed time zones or formats can limit its usefulness.
- The monitor observes only complete appended lines while it is running; it is not a service, alerting system, or durable event collector. Same-size/larger file replacement or log rotation may not be detected.

## Troubleshooting

- `No module named sklearn`: install project dependencies with `python -m pip install -r requirements.txt` using the project `.venv` interpreter.
- `Log file does not exist`: check the path relative to the folder where you ran the command, or provide an absolute path.
- `Only .log and .txt files are supported`: rename only if the file really contains plain text logs; binary files are intentionally unsupported.
- `Log file is empty`: select a populated log. Empty input is rejected rather than silently reported as a clean analysis.
- To inspect a custom sample without saving artifacts to the default folder, provide `--reports-dir` and `--db` paths in a writable location.