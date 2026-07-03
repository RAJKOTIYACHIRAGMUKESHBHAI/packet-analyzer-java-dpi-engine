# Packet Analyzer

## Project Overview

Packet Analyzer is a Java-based PCAP inspection and filtering tool. It reads packet captures, parses network headers, extracts application hints from HTTP and TLS traffic, applies rule-based blocking decisions, forwards allowed packets to a new PCAP file, and produces runtime statistics and reports.

The purpose of the DPI Engine is to turn raw packet data into flow-aware inspection decisions. It reads packets from an input capture, classifies them using protocol parsing and payload inspection, applies blocking rules, tracks connection state and flow statistics, and writes the packets that are allowed to an output capture.

## Key Features

The following features are implemented in the Java codebase:

- PCAP file reading via `PcapReader`
- PCAP file writing via `DPIEngine` output handling and `PcapPacketHeader` serialization
- Ethernet frame parsing via `PacketParser`
- IPv4 packet parsing via `PacketParser`
- TCP packet parsing via `PacketParser`
- UDP packet parsing via `PacketParser`
- DNS traffic detection via `DNSExtractor`
- HTTP Host extraction via `HTTPHostExtractor`
- HTTPS SNI extraction via `SNIExtractor`
- QUIC SNI probing support via `QUICSNIExtractor`
- Application classification via `RuleManager.sniToAppType`
- Five-tuple flow tracking via `FiveTuple`
- Connection tracking via `ConnectionTracker`
- Traffic statistics via `DPIStats`, `FPManager`, `LBManager`, and `GlobalConnectionTable`
- Packet filtering via `RuleManager.shouldBlock`
- IP blocking via `RuleManager`
- Domain blocking via `RuleManager`
- Application blocking via `RuleManager`
- Port blocking via `RuleManager`
- Rule persistence via `RuleManager.loadRules()` and `RuleManager.saveRules()`
- Rule-based filtering via `RuleManager`
- Packet forwarding for allowed packets via `DPIEngine`
- Packet dropping for blocked packets via `FastPathProcessor`
- Flow statistics via `ConnectionTracker` and `GlobalConnectionTable`
- Reporting dashboards via `DPIEngine.generateReport()`, `FPManager.generateClassificationReport()`, and `GlobalConnectionTable.generateReport()`
- Multi-threading via `LoadBalancer`, `FastPathProcessor`, `LBManager`, and `FPManager`
- Maven build support via `pom.xml`
- Java package architecture under `com.packetanalyzer`
- Logging through `System.out` and `System.err`
- Exception handling through checked I/O handling in readers, writers, and setup flows
- Configuration support via `DPIEngine.Config`
- Java collections for flow tables, statistics, and rule sets
- File I/O for PCAP reading, PCAP writing, and rules persistence
- Concurrency primitives such as `AtomicBoolean`, `AtomicLong`, `ReentrantReadWriteLock`, and `ThreadSafeQueue`

Not implemented and therefore not documented as features:

- Command-line argument parsing framework
- External configuration file format beyond rule persistence
- Structured logging framework
- JSON or YAML config loader
- GUI dashboard
- Native packet capture support

## Project Architecture

```text
Input PCAP
   |
   v
PcapReader
   |
   v
PacketParser
   |
   v
PacketJob creation
   |
   v
LBManager
   |
   +--> LoadBalancer 0 ---> FastPathProcessor 0 ---> PacketOutputCallback ---> Output Queue ---> Output PCAP
   |
   +--> LoadBalancer 1 ---> FastPathProcessor 1 ---> PacketOutputCallback ---> Output Queue ---> Output PCAP
   |
   +--> ...
   |
   +--> ConnectionTracker
   |
   +--> RuleManager
   |
   +--> Reporting / Statistics
```

The flow is:

1. `PcapReader` opens the PCAP file and reads the global header.
2. Each packet is read into a `RawPacket`.
3. `PacketParser` decodes Ethernet, IPv4, TCP, and UDP headers into `ParsedPacket`.
4. `DPIEngine` converts parsed packets into `PacketJob` objects.
5. `LBManager` hashes the five-tuple and routes each packet to a load balancer.
6. `LoadBalancer` hashes the same flow again and sends it to a fast path worker.
7. `FastPathProcessor` tracks the connection, inspects payloads, and applies rules.
8. `RuleManager` decides whether the packet should be forwarded or dropped.
9. Forwarded packets are written to the output PCAP.
10. Statistics are collected by the engine, fast path workers, and connection tables.
11. Reports are generated at the end of processing.

## Folder Structure

```text
packet_analyzer/
├── pom.xml
├── README.md
├── WINDOWS_SETUP.md
├── generate_test_pcap.py
├── test_dpi.pcap
├── output.pcap
└── src/main/java/com/packetanalyzer/
    ├── app/
    │   ├── DpiCliMain.java
    │   ├── LegacyMultiThreadDpiPrototype.java
    │   ├── LegacySingleThreadDpiDemo.java
    │   ├── Main.java
    │   ├── MainDpi.java
    │   ├── MainSimple.java
    │   ├── MainWorking.java
    │   ├── PacketAnalyzerMain.java
    │   └── SimpleSniProbeMain.java
    ├── concurrent/
    │   └── ThreadSafeQueue.java
    ├── conn/
    │   ├── ConnectionTracker.java
    │   └── GlobalConnectionTable.java
    ├── engine/
    │   └── DPIEngine.java
    ├── inspect/
    │   ├── DNSExtractor.java
    │   ├── HTTPHostExtractor.java
    │   ├── QUICSNIExtractor.java
    │   └── SNIExtractor.java
    ├── io/
    │   ├── PcapGlobalHeader.java
    │   ├── PcapPacketHeader.java
    │   ├── PcapReader.java
    │   └── RawPacket.java
    ├── model/
    │   ├── AppType.java
    │   ├── Connection.java
    │   ├── ConnectionState.java
    │   ├── DPIStats.java
    │   ├── FiveTuple.java
    │   ├── PacketAction.java
    │   └── PacketJob.java
    ├── parse/
    │   ├── EthernetHeader.java
    │   ├── IPv4Header.java
    │   ├── PacketParser.java
    │   ├── ParsedPacket.java
    │   ├── TCPHeader.java
    │   └── UDPHeader.java
    ├── pipeline/
    │   ├── FPManager.java
    │   ├── FastPathProcessor.java
    │   ├── LBManager.java
    │   ├── LoadBalancer.java
    │   └── PacketOutputCallback.java
    ├── rules/
    │   └── RuleManager.java
    └── util/
        └── PortableNet.java
```

## Technologies Used

The project uses the following technologies:

- Java 17
- Maven
- Java Object-Oriented Programming
- Java Collections Framework
- Java File I/O
- Java Concurrency primitives
- Java Threads
- Java Streams
- TCP/IP packet parsing concepts
- PCAP file format handling
- Regular PCAP binary reading and writing

## How It Works

1. The selected entry point creates a `DPIEngine` or one of the demo launchers.
2. `PcapReader` opens the input capture file and reads packets one at a time.
3. `PacketParser` extracts Ethernet, IPv4, TCP, and UDP details.
4. `DPIEngine` converts each parsed packet into a `PacketJob` with a five-tuple and payload offsets.
5. `LBManager` chooses a `LoadBalancer` using a hash of the flow tuple.
6. The `LoadBalancer` chooses a `FastPathProcessor` using the same flow tuple.
7. `FastPathProcessor` creates or reuses a `Connection` from `ConnectionTracker`.
8. The processor inspects payloads to detect TLS SNI, HTTP Host values, or DNS names.
9. Detected names are mapped to application types using `RuleManager.sniToAppType`.
10. `RuleManager` evaluates IP, port, application, and domain rules.
11. Allowed packets are sent to the output queue and written to the output PCAP.
12. Dropped packets are counted and excluded from the output file.
13. Each worker updates packet, connection, and classification statistics.
14. At the end, the engine prints a report summarizing packet, filtering, load balancing, and rule statistics.

## Build Instructions

Build the project with Maven:

```bash
mvn clean package
```

This compiles the Java sources and creates the JAR in `target/`.

## Run Instructions

Run the default packet summary application:

```bash
mvn exec:java
```

Run the packet summary against a PCAP file:

```bash
mvn exec:java -Dexec.mainClass=com.packetanalyzer.app.PacketAnalyzerMain -Dexec.args="test_dpi.pcap 5"
```

Run the SNI probe demo:

```bash
mvn exec:java -Dexec.mainClass=com.packetanalyzer.app.SimpleSniProbeMain -Dexec.args="test_dpi.pcap"
```

Run the DPI engine CLI and write filtered traffic to a new PCAP:

```bash
mvn exec:java -Dexec.mainClass=com.packetanalyzer.app.DpiCliMain -Dexec.args="test_dpi.pcap output.pcap --block-app YouTube --block-ip 192.168.1.50 --block-domain *.facebook.com"
```

## Example Outputs

Packet summary example:

```text
========== Packet #1 ==========
Time: 2023-11-15 03:43:20.484823

[Ethernet]
  Source MAC:      00:11:22:33:44:55
  Destination MAC: aa:bb:cc:dd:ee:ff
  EtherType:       0x0800

[IPv4]
  Source IP:      192.168.1.100
  Destination IP: 142.250.185.206
  Protocol:       TCP
  TTL:            64

[TCP]
  Source Port:      54552
  Destination Port: 443
  Sequence Number:  1000
  Ack Number:       0
  Flags:            SYN
```

DPI report example:

```text
╔══════════════════════════════════════════════════════════════╗
║                    DPI ENGINE STATISTICS                    ║
╠══════════════════════════════════════════════════════════════╣
║ PACKET STATISTICS                                           ║
║   Total Packets:               40                          ║
║   Total Bytes:             123456                          ║
║   TCP Packets:                  32                          ║
║   UDP Packets:                   8                          ║
╠══════════════════════════════════════════════════════════════╣
║ FILTERING STATISTICS                                        ║
║   Forwarded:                    34                          ║
║   Dropped/Blocked:               6                          ║
║   Drop Rate:                 15.00%                        ║
╠══════════════════════════════════════════════════════════════╣
║ FAST PATH STATISTICS                                        ║
║   FP Processed:                 40                          ║
║   FP Forwarded:                 34                          ║
║   FP Dropped:                    6                          ║
║   Active Connections:           18                          ║
╚══════════════════════════════════════════════════════════════╝
```

Classification report example:

```text
╔══════════════════════════════════════════════════════════════╗
║                 APPLICATION CLASSIFICATION REPORT           ║
╠══════════════════════════════════════════════════════════════╣
║ Total Connections:             18                           ║
║ Classified:                    14 (77.8%)                  ║
║ Unidentified:                   4 (22.2%)                  ║
╠══════════════════════════════════════════════════════════════╣
║                    APPLICATION DISTRIBUTION                 ║
║ YouTube                        4  22.2% ####               ║
║ Google                         3  16.7% ###                ║
║ Facebook                       2  11.1% ##                 ║
╚══════════════════════════════════════════════════════════════╝
```

## Future Improvements

Realistic next steps for this codebase include:

- Fixing the remaining classification aggregation bug in the legacy `FPManager` helper so totals are local to each report call
- Replacing `System.out` logging with a structured logging framework
- Adding a formal command-line option parser
- Adding configurable queue sizes to the engine pipeline
- Improving QUIC parsing beyond the current simplified SNI probe
- Adding bidirectional flow classification heuristics
- Supporting IPv6 packet parsing
- Adding checksum validation for parsed packets
- Adding unit tests for packet parsing and rule matching
- Writing blocked/allowed statistics to a structured report file
- Adding richer rule persistence formats such as JSON or YAML
- Adding a GUI or web dashboard for live statistics
- Improving PCAP writing with explicit endianness handling and output validation

## Notes

- `generate_test_pcap.py` creates `test_dpi.pcap` and remains unchanged.
- `output.pcap` is a sample filtered output file and can be regenerated by the Java CLI.
