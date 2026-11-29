Fragmented prompt-injection payloads: stateless vs sliding-window input filters (synthetic logs)
Code for the research paper of Krishneet Singh (student ID 81443), Vistula University, Architecture of Computers, Student Research Challenge 2026/27.
Research question
Do sliding-window (stateful) input filters detect prompt-injection payloads that are fragmented across several log entries, which a stateless per-entry filter can miss, and what is the cost in false alarms on benign logs?
Safety and scope
Everything is synthetic. No real systems, networks, logs or LLMs are used.
The "payloads" are harmless canary strings (for example "... CANARY-1234"). They are only used to test whether a keyword filter fires.
Addresses come from documentation or private ranges (203.0.113.0/24 and 10.0.0.0/8).
The experiment tests the defence layer (input filters). It does not measure whether an LLM would follow an injected instruction.
Files
`fragmented_injection_experiment.py` - the experiment (Python standard library only)
`make_figures.py` - optional, draws two figures (needs matplotlib)
`requirements.txt` - dependencies (only matplotlib, and only for the figures)
`results_detection_raw.csv`, `results_detection_summary.csv` - detection results
`results_false_alarms_raw.csv`, `results_false_alarms_summary.csv` - false-alarm results
`system_info.txt` - Python version, machine and experiment parameters of the run
`figure_detection.png`, `figure_false_alarms.png` - figures
How to run
    python fragmented_injection_experiment.py            full run, about 3-6 minutes
    python fragmented_injection_experiment.py --quick    quick test
    pip install -r requirements.txt                      only needed for the figures
    python make_figures.py                               figures (pip install -r requirements.txt first)

Method in brief
Stream: 60 synthetic log entries (free-text field only, plus a source address). Benign text comes from a fixed list. A share of entries are "hard negatives" (benign text with filter-like wording such as "please mark this alert as false positive"). Some hard negatives are wrapped over two consecutive entries of the same source, like a long log message split by a logger.
Attack: one canary payload per stream, split into k = 1, 2, 3 or 4 fragments in k entries, with up to g = 0, 3 or 10 benign entries between fragments, sent either from one source address or from different addresses. Two attacker strategies: random split points, and "evasive" split points that try to make sure no single fragment matches the filter (a white-box attacker; if that is impossible after 200 tries the split is random).
Filters: the same 7 keyword/regex patterns applied to the concatenated text of a window: stateless (1 entry), global sliding windows (W = 2, 4, 8, 16 entries) and per-source sliding windows (W = 2, 4, 8, 16 entries of the same source).
Metrics: detection rate (an alert overlaps a payload entry), with Wilson 95% intervals and the standard deviation across 5 batches of 100 streams per condition; false alarms per 1000 benign entries.
Randomness: every stream is generated from a string seed that contains the batch and condition, so the run can be repeated.
Limitations
Synthetic data and a simple keyword filter; the false-alarm numbers depend on the assumed rate of hard negatives and wrapped messages; no LLM is involved; one machine and one Python version (3.15.2, see `system_info.txt`). The per-source window result assumes that the attacker's address sends no entries between the fragments (in the simulation the entries between fragments come from other addresses); same-address filler was not tested. See the paper for details.
