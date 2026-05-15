# CICO .NET Decompiler

<p align="center">
  <img alt="CICO project banner" src="https://img.shields.io/badge/CICO-.NET%20Decompiler-2D3748?style=for-the-badge" />
</p>

<p align="center">
  <b>A local client-server decompiler for inspecting C# .exe and .dll binaries.</b>
</p>

<p align="center">
  <a href="#features">Features</a> |
  <a href="#screenshots">Screenshots</a> |
  <a href="#architecture">Architecture</a> |
  <a href="#technology-stack">Tech Stack</a> |
  <a href="#project-presentation">Presentation</a> |
  <a href="#running-the-project">Run</a>
</p>

<p align="center">
  <img alt="C++" src="https://img.shields.io/badge/C%2B%2B-17%2B-00599C?style=for-the-badge&logo=cplusplus&logoColor=white" />
  <img alt="Python" src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" />
  <img alt="Flet" src="https://img.shields.io/badge/Flet-Desktop%20GUI-009688?style=for-the-badge&logo=flutter&logoColor=white" />
  <img alt="Windows" src="https://img.shields.io/badge/Windows-Server-0078D4?style=for-the-badge&logo=windows&logoColor=white" />
  <img alt="TCP" src="https://img.shields.io/badge/TCP-Socket%20Protocol-111111?style=for-the-badge" />
  <img alt="Graphviz" src="https://img.shields.io/badge/Graphviz-CFG%20Rendering-F2994A?style=for-the-badge&logo=graphviz&logoColor=white" />
  <img alt="JSON" src="https://img.shields.io/badge/JSON-Protocol-000000?style=for-the-badge&logo=json&logoColor=white" />
</p>

## Overview

CICO is an educational reverse-engineering and compiler-analysis project. It combines a native C++ decompilation server with a Python desktop client, allowing users to load .NET binaries, inspect reconstructed C#-like code, and visualize Control Flow Graphs (CFGs).

The project focuses on the complete decompiler pipeline: PE/.NET loading, metadata parsing, IL disassembly, control-flow analysis, type analysis, AST generation, and a usable visual client experience.

## Features

| Area | Capability |
| --- | --- |
| Binary loading | Upload local `.exe` and `.dll` files through the desktop GUI |
| .NET validation | Detect whether the selected file contains a valid CLI/.NET header |
| Metadata parsing | Read PE sections, CLI metadata, metadata tables, and .NET heaps |
| IL processing | Decode method bodies into IL instructions |
| Control flow | Build CFGs and export Graphviz DOT output |
| Analysis | Run data-flow, type, and idiom analysis over decoded instructions |
| Code generation | Generate a C#-like source representation |
| GUI output | Display syntax-highlighted code and rendered CFG diagrams |
| Export | Save decompiled code as `.cs` or `.txt`, and save CFG images as `.png` |
| History | Keep decompilation results in the running client session |

## Screenshots

Client screenshots and preview media are stored under [`docs/screenshots/`](docs/screenshots/) and [`docs/presentation/`](docs/presentation/).

<p align="center">
  <img alt="CICO client initial state" src="docs/screenshots/p3.png" width="850" />
</p>

<p align="center">
  <b>Client Initial State</b>
</p>

## Client Demo

<p align="center">
  <video src="docs/presentation/v1.mp4" controls width="850"></video>
</p>

<p align="center">
  <a href="docs/presentation/v1.mp4">Open the client demo video</a>
</p>

## Project Presentation

The full project presentation explains the idea, architecture, implementation flow, and design decisions in more detail.

Editable source presentation:

[Download the PowerPoint version](docs/presentation/CICO_Project_Presentation.pptx)

## Who It Is For

CICO is useful for:

- Students learning how .NET executables are structured.
- Developers exploring compiler internals, IL, metadata, and AST generation.
- Reverse-engineering learners who want a readable local decompiler workflow.
- Security researchers who need a small inspectable .NET binary analysis codebase.
- Coursework, lab, or demo projects around PE loading and decompilation concepts.

CICO is not intended to replace production-grade decompilers such as ILSpy, dnSpy, or JetBrains dotPeek. It is best treated as a learning-focused and extensible implementation.

## Architecture

```mermaid
flowchart LR
    User[User] --> GUI[Python Flet GUI]
    GUI -->|TCP 127.0.0.1:5555| Server[C++ Decompiler Server]
    Server --> Loader[.NET / PE Loader]
    Loader --> Metadata[Metadata Tables and Heaps]
    Metadata --> Disassembler[IL Disassembler]
    Disassembler --> CFG[Control Flow Graph]
    Disassembler --> Analysis[Data Flow, Type Analysis, Idioms]
    Analysis --> AST[AST Generation]
    AST --> Code[C# Output]
    CFG --> Dot[Graphviz DOT Output]
    Code --> Server
    Dot --> Server
    Server -->|JSON + delimiter| GUI
    GUI --> QuickChart[QuickChart Graphviz API]
    QuickChart --> GUI
```

## System Components

| System | Location | Technology | Host / Port | Responsibility |
| --- | --- | --- | --- | --- |
| Desktop Client | [`GUI/`](GUI/) | Python, Flet | Connects to `127.0.0.1:5555` | Select files, display code, display CFGs, export results |
| Decompiler Server | [`Decompiler/`](Decompiler/) | C++, Winsock | Listens on `0.0.0.0:5555` | Receive binaries, decompile them, return JSON |
| CFG Renderer | External service | QuickChart Graphviz API | HTTPS `443` | Convert DOT graphs into PNG images |

The server listen port is defined in [`Decompiler/main.cpp`](Decompiler/main.cpp):

```cpp
#define SERVER_LISTEN_PORT 5555
```

The client connection settings are defined in [`GUI/constants.py`](GUI/constants.py):

```python
SERVER_IP = "127.0.0.1"
SERVER_PORT = 5555
```

## Technology Stack

### Client

| Technology | Usage |
| --- | --- |
| Python 3.10+ | Desktop client logic |
| Flet | Cross-platform GUI |
| Sockets | Client-server communication |
| JSON | Response parsing |
| Tkinter dialogs | File save/export dialogs |
| QuickChart Graphviz API | CFG rendering |

### Server

| Technology | Usage |
| --- | --- |
| C++17+ | Decompiler engine and TCP server |
| Visual Studio | Solution and project build system |
| Winsock2 | Windows socket communication |
| `std::thread` | Multi-client request handling |
| `nlohmann::json` | JSON response creation |

### Decompiler Core

- PE and .NET CLI header loading
- Metadata stream parsing: `#Strings`, `#US`, `#GUID`, `#Blob`
- Metadata table analysis
- IL instruction decoding
- Control Flow Graph generation
- Data-flow analysis
- Type analysis
- Idiom recognition
- AST-to-C# output generation

## Project Structure

```text
CICO-C-Sharp-Decompiler/
+-- Decompiler/
|   +-- main.cpp                    # TCP server entry point
|   +-- DecompilerSession.*          # Main decompilation pipeline
|   +-- DotNetLoader.*               # PE/.NET metadata loading
|   +-- Disassembler.*               # IL method-body decoding
|   +-- ControlFlowGraph.*           # CFG generation and DOT export
|   +-- ControlFlowAnalyzer.*        # Control-flow analysis helpers
|   +-- DataFlowAnalysis.*           # Data-flow analysis
|   +-- TypeAnalysis.*               # Method signatures and AST typing
|   +-- Idioms.*                     # Higher-level IL pattern recognition
|   +-- AST.h                        # AST representation and C# rendering
|   +-- OpCodeData.*                 # IL opcode metadata
|   +-- MetadataTables.h             # .NET metadata table structures
|   +-- Structs.h                    # Shared binary/metadata structs
|   +-- json.hpp                     # nlohmann::json
|   +-- Decompiler.sln               # Visual Studio solution
|   +-- Decompiler.vcxproj           # Visual Studio C++ project
+-- GUI/
|   +-- main.py                      # Flet app entry point
|   +-- communicator.py              # TCP client protocol
|   +-- constants.py                 # Ports, status codes, UI constants
|   +-- code_viewer.py               # C# output display
|   +-- cfg_viewer.py                # DOT splitting, rendering, and PNG export
+-- Flowcharts/
|   +-- ProjectArchitecture.drawio
|   +-- loaderComponent.drawio
|   +-- DecompilerComponents.drawio
|   +-- Decompiler.drawio
+-- docs/
|   +-- screenshots/                 # Client screenshots
|   +-- presentation/                # Project presentation files
+-- README.md
```

## Requirements

### Server

- Windows
- Visual Studio 2022 or newer
- MSVC Platform Toolset `v143`
- Windows 10 SDK
- C++ build tools

The server is currently Windows-oriented because it uses Winsock and Visual Studio project files.

### Client

- Python 3.10 or newer
- `pip`
- Flet
- Internet access for CFG rendering through QuickChart

Install the Python dependency:

```bash
pip install flet
```

Optional virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate       # macOS/Linux
.venv\Scripts\activate          # Windows PowerShell
pip install flet
```

## Setup

### 1. Clone the Repository

```bash
git clone <repository-url>
cd CICO-C-Sharp-Decompiler
```

### 2. Build the C++ Server

Open the Visual Studio solution:

```text
Decompiler/Decompiler.sln
```

Then:

1. Select `Debug` or `Release`.
2. Select the desired platform, usually `x64`.
3. Build the solution.
4. Run the generated `Decompiler.exe`.

The server should print:

```text
Server started. Waiting for binary connections...
```

### 3. Install the Python Client Dependency

From the repository root:

```bash
pip install flet
```

## Running the Project

Start the server first:

```text
Run Decompiler.exe from Visual Studio or from the build output directory.
```

Then start the GUI client:

```bash
python GUI/main.py
```

The client opens a desktop window titled:

```text
CICO .NET Decompiler
```

## Client Usage

1. Click `Select .EXE / .DLL`.
2. Choose a .NET executable or library.
3. Click `Decompile`.
4. View the generated C# source in the `C# Source Code` tab.
5. Open the `CFG` tab to view generated control-flow graphs.
6. Use `Export .cs` to save the source output.
7. Use `Save Image` to export a rendered CFG as PNG.
8. Use `Save to History` to keep the current result inside the running GUI session.

## Network Protocol

The client and server use a simple TCP protocol.

### Client to Server

The client sends:

1. A 4-byte little-endian unsigned integer containing the binary size.
2. The raw `.exe` or `.dll` bytes.

Implemented in [`GUI/communicator.py`](GUI/communicator.py):

```python
size_header = struct.pack("<I", len(file_bytes))
self.sock.sendall(size_header)
self.sock.sendall(file_bytes)
```

### Server to Client

The server replies with JSON followed by a delimiter:

```json
{
  "status_code": 200,
  "code": "...decompiled C#...",
  "cfg": "...Graphviz DOT..."
}
```

Response delimiter:

```text
*&*&*&*&
```

The delimiter allows the Python client to know when the JSON response is complete.

## Decompiler Pipeline

The main decompilation flow lives in [`Decompiler/DecompilerSession.cpp`](Decompiler/DecompilerSession.cpp).

```mermaid
flowchart TD
    A[Raw binary buffer] --> B[Check .NET CLI header]
    B --> C[Read PE sections]
    C --> D[Read CLI header]
    D --> E[Read metadata header]
    E --> F[Analyze metadata tables]
    F --> G[Read metadata streams]
    G --> H[Parse method definitions]
    H --> I[Read method bodies]
    I --> J[Disassemble IL]
    J --> K[Build CFG]
    J --> L[Analyze types and idioms]
    L --> M[Generate AST]
    M --> N[Render C# output]
    K --> O[Export DOT CFG]
    N --> P[JSON response]
    O --> P
```

## Status Codes

| Code | Source | Meaning |
| --- | --- | --- |
| `200` | Server | Decompilation completed successfully |
| `210` | Server | The uploaded file is not a valid C#/.NET binary |
| `220` | Server/client constants | Metadata extraction error |
| `400` | Client | Could not connect to the server |
| `410` | Client | Transmission, timeout, empty response, or invalid JSON error |
| `500` | Server | Internal decompiler failure, such as invalid CLI metadata offset |

## Limitations

- The server currently targets Windows because it uses Winsock and Visual Studio project files.
- CFG rendering depends on the external QuickChart Graphviz API.
- Decompiled output is a best-effort C# reconstruction and may not match the original source exactly.
- Advanced .NET features may require additional metadata, type, and IL pattern support.
- There is no automated test suite in the repository yet.
- The GUI history is in-memory only and resets when the client closes.

## Roadmap

- Add a `requirements.txt` for the Python client.
- Add automated unit tests for metadata parsing and IL disassembly.
- Add offline Graphviz rendering as an alternative to QuickChart.
- Add configurable server host and port in the GUI.
- Improve error messages returned from the server.
- Add support for more IL idioms and high-level C# constructs.
- Add persistent result history.
- Add CI builds for the C++ server and Python client.
- Package the GUI as a desktop executable.

## Flowcharts

The repository includes Draw.io flowcharts under [`Flowcharts/`](Flowcharts/).

To open and edit them:

1. Go to [draw.io](https://app.diagrams.net/).
2. Click `File`.
3. Click `Import From`.
4. Choose `Device` or `GitHub`.
5. Select the `.drawio` file you want to open.

Preview examples:

<table>
  <tr>
    <td align="center" width="50%">
      <img alt="CICO flowchart preview 1" src="docs/screenshots/p1.drawio.png" width="360" />
    </td>
    <td align="center" width="50%">
      <img alt="CICO flowchart preview 2" src="docs/screenshots/p2.drawio.png" width="360" />
    </td>
  </tr>
  <tr>
    <td align="center"><b>Flowchart Preview 1</b></td>
    <td align="center"><b>Flowchart Preview 2</b></td>
  </tr>
</table>

## Development Notes

When changing the protocol, update both:

- [`GUI/communicator.py`](GUI/communicator.py)
- [`Decompiler/main.cpp`](Decompiler/main.cpp)

When changing status codes, update both:

- [`GUI/constants.py`](GUI/constants.py)
- The server-side result generation in [`Decompiler/DecompilerSession.cpp`](Decompiler/DecompilerSession.cpp)

When working on CFG rendering, remember that the client receives raw DOT from the server and sends it to QuickChart from [`GUI/cfg_viewer.py`](GUI/cfg_viewer.py).

## License

No license file is currently included in this repository. Add a license before distributing or publishing the project as open source.
