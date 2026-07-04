# packet-analyzer-java-dpi-engine
A multi-threaded, Java 17-based Deep Packet Inspection (DPI) Engine and Packet Analyzer. This tool ingests raw PCAP captures, decodes network headers (Ethernet, IPv4, TCP, UDP), and utilizes a load-balanced worker pipeline to track 5-tuple flows in real-time. I
# 🚀 Packet Analyzer - Java DPI Engine

## 📌 Overview
A high-performance Deep Packet Inspection (DPI) engine built in Java that analyzes PCAP network traffic, performs flow tracking, application classification, and rule-based filtering.

---

## ⚙️ Features

- Deep Packet Inspection (DPI)
- PCAP file parsing and rewriting
- Five-tuple flow tracking system
- Application classification (HTTP, HTTPS, DNS)
- TLS SNI extraction for domain detection
- Rule-based firewall engine (IP, domain, app blocking)
- Multi-threaded packet processing pipeline
- Connection lifecycle tracking
- Traffic analytics reporting

---

## 🏗️ Architecture

PCAP Reader → Parser → Pipeline → Engine → Rules → Output Writer  
                     ↓  
             Connection Tracker

---

## 🛠️ Tech Stack

- Java 17+
- Maven
- TCP/IP Networking
- Multithreading
- PCAP Analysis

---

## 🚀 How to Run

### Build
```bash
mvn clean package
