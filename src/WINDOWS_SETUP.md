# Windows Setup Guide

This guide explains how to build and run the Java version of Packet Analyzer on Windows.

## 1. Install JDK

Install JDK 17 or newer.

Recommended options:

- Eclipse Temurin 17
- Microsoft Build of OpenJDK 17

Verify the installation:

```cmd
java -version
javac -version
```

## 2. Install Maven

Install Apache Maven 3.9 or newer.

Verify the installation:

```cmd
mvn -version
```

## 3. Configure `JAVA_HOME`

1. Open System Properties.
2. Go to Advanced > Environment Variables.
3. Add or update `JAVA_HOME` to your JDK folder, for example:

```cmd
C:\Program Files\Eclipse Adoptium\jdk-17.0.x
```

4. Add `%JAVA_HOME%\bin` to your `Path` variable.
5. Open a new terminal and verify again with `java -version` and `mvn -version`.

## 4. Build the Project

Open Command Prompt or PowerShell in the project root and run:

```cmd
mvn clean package
```

The compiled classes and JAR will be placed in `target/`.

## 5. Run From the Command Line

Run the default packet analyzer:

```cmd
mvn exec:java
```

Run the packet analyzer against the sample PCAP:

```cmd
mvn exec:java -Dexec.args="test_dpi.pcap 10"
```

Run the DPI engine CLI:

```cmd
mvn exec:java -Dexec.mainClass=com.packetanalyzer.app.DpiCliMain -Dexec.args="test_dpi.pcap output.pcap --block-app YouTube"
```

## 6. Run in VS Code

1. Install the Java Extension Pack.
2. Open the project folder in VS Code.
3. Open a terminal in the workspace.
4. Run:

```cmd
mvn clean package
```

5. Use the Run and Debug view to launch `com.packetanalyzer.app.Main` or `com.packetanalyzer.app.DpiCliMain`.

## 7. Run in IntelliJ IDEA

1. Open IntelliJ IDEA.
2. Select Open and choose the project folder.
3. Let IntelliJ import the Maven project from `pom.xml`.
4. Set Project SDK to JDK 17 or newer.
5. Open `com.packetanalyzer.app.Main` or `com.packetanalyzer.app.DpiCliMain` and click Run.

## 8. Sample Commands

Generate example PCAP data:

```cmd
python generate_test_pcap.py
```

Analyze the generated sample capture:

```cmd
mvn exec:java -Dexec.mainClass=com.packetanalyzer.app.PacketAnalyzerMain -Dexec.args="test_dpi.pcap 5"
```

Filter traffic into a new capture:

```cmd
mvn exec:java -Dexec.mainClass=com.packetanalyzer.app.DpiCliMain -Dexec.args="test_dpi.pcap output.pcap --block-domain *.facebook.com"
```
