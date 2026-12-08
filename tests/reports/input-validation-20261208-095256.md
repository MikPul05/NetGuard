# NetGuard - Input validation tests (TC-02)

- Date: 2026-12-08 09:52:56
- Commit: aaf0ee1
- Result: 9 PASS, 4 FAIL
- Docker: 28.5.1 on Docker Desktop (containerized), kernel 6.18.58.1-microsoft-standard-WSL2
- Docker resources: 12 CPUs, 7.7 GB RAM
- Host CPU: AMD Ryzen 5 2600 Six-Core Processor
- Host RAM: 7.7 GB
- Python: 3.12.3

| ID | Test case | Conditions | Expected result | Actual result | Status | Comments |
|---|---|---|---|---|---|---|
| IV-empty | Importer rejects empty capture (TC-02, F01) | netguard extract badinput/empty.pcap | non-zero exit, clear error, no output file | exit=1, output=no, error='Error while opening the file: truncated dump file; tried to read 4 file header bytes, only' | PASS |  |
| IV-truncated_header | Importer rejects truncated header capture (TC-02, F01) | netguard extract badinput/truncated_header.pcap | non-zero exit, clear error, no output file | exit=1, output=no, error='Error while reading the file: truncated dump file; tried to read 16 header bytes, only got' | PASS |  |
| IV-truncated_mid | Importer rejects truncated mid capture (TC-02, F01) | netguard extract badinput/truncated_mid.pcap | non-zero exit, clear error, no output file | exit=1, output=no, error='Error while reading the file: truncated dump file; tried to read 54 captured bytes, only g' | PASS |  |
| IV-random | Importer rejects random capture (TC-02, F01) | netguard extract badinput/random.pcap | non-zero exit, clear error, no output file | exit=1, output=no, error='Error while opening the file: unknown file format' | PASS |  |
| IV-text | Importer rejects text capture (TC-02, F01) | netguard extract badinput/text.pcap | non-zero exit, clear error, no output file | exit=1, output=no, error='Error while opening the file: unknown file format' | PASS |  |
| IV-missing | Importer rejects missing capture (TC-02, F01) | netguard extract badinput/missing.pcap | non-zero exit, clear error, no output file | exit=1, output=no, error='extract: input file not found: badinput/missing.pcap (is it inside the mounted /data volum' | PASS |  |
| IV-valid | Importer accepts a valid capture (TC-01) | netguard extract test_attacks.pcap | exit 0, flows written | exit=0, output=yes | PASS |  |
| IV-flow-structure | Malformed flow records rejected (TC-02) | 5 lines: broken JSON, wrong schema_version, missing flow, missing start time, JSON array | 0 published, 5 rejected | published=0, rejected=5 | PASS |  |
| IV-flow-values | Flow records with invalid values rejected (TC-02) | 5 flows: IP 999.1.1.1, port 70000, negative bytes, protocol 'tcp', 0 packets | 5 rejected, nothing stored | published=5, rejected=0, stored in DB=3 | FAIL | values are not validated before publishing/persisting |
| IV-flow-survive | Components keep running after bad flows (TC-02) | restart count and state of detector, consumer, api | no restarts, all running | restarted/stopped: bf2c3a622efe | FAIL |  |
| IV-broker-store | Garbage messages on the broker are not stored (TC-02) | 5 junk messages to 'flows', 4 to 'detections' | no alert/detection created from junk | 0 alert(s) created | PASS |  |
| IV-broker-logged | Rejected messages are logged (TC-02, NFR08) | logs after the junk messages | detector and consumer log the rejection | detector logs rejects: False, consumer logs skip/error: True | FAIL | detector only counts rejects in its next 'run:' line; junk alone is never logged |
| IV-broker-survive | Components keep running after junk messages (TC-02) | restart count and state of detector, consumer, api | no restarts, all running | restarted/stopped: cba39a56cdd2, bf2c3a622efe | FAIL |  |
