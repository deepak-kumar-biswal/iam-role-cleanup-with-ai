# IAM Role Cleanup Platform - Diagram Generation

This directory contains Python scripts to generate architecture diagrams using the "Diagrams as Code" approach.

## Prerequisites

```bash
pip install diagrams
```

> **Note:** The `diagrams` library requires [Graphviz](https://graphviz.org/download/) to be installed on your system.

### Install Graphviz

**Windows:**
```bash
choco install graphviz
# or
winget install graphviz
```

**macOS:**
```bash
brew install graphviz
```

**Linux (Ubuntu/Debian):**
```bash
sudo apt-get install graphviz
```

## Available Diagrams

| Script | Output | Description |
|--------|--------|-------------|
| `architecture.py` | `iam_cleanup_architecture.png` | Full platform architecture |
| `workflow.py` | `iam_cleanup_workflow.png` | Simplified workflow diagram |

## Usage

```bash
cd diagrams
python architecture.py
python workflow.py
```

## Output

The scripts generate PNG files in the current directory:
- `iam_cleanup_architecture.png` - Complete architecture with all components
- `iam_cleanup_workflow.png` - Simplified workflow showing the processing pipeline

## Customization

You can modify the scripts to:
- Change diagram direction (`TB`, `LR`, `BT`, `RL`)
- Adjust node spacing (`nodesep`, `ranksep`)
- Add/remove components
- Change edge styles and colors
