# FortiOS Syntax-Feedback Loop Agent

Proof-of-concept code for the paper "Syntax-feedback loop LLM Agents for
Firewall Configuration: A Proof-of-Concept Evaluation on Fortinet FortiOS".

**Warning:** this tool executes LLM-generated commands on a firewall over SSH.
Use only on a lab/test device and review all output before approving.

## What it does
Hybrid retrieval (dense + BM25, Reciprocal Rank Fusion) over FortiOS docs, a
persistent environment.json state file, a deterministic syntax validator, and
an SSH execution loop with a user-approval step.

## Requirements
- Node.js
- Gemini API key
- A FortiGate VM running FortiOS 7.4.x with SSH enabled

## Setup
1. Clone this repo and run `npm install`
2. Copy `.env.example` to `.env` and fill in your values
3. Download the FortiOS 7.4.11 CLI Reference and Administration Guide from
   Fortinet (not included in this repo) and put them in the docs folder
4. Build the index and run the agent (see the entry script in this repo)

## Configuration used in the paper
Chunk size 2,000 characters, 300 overlap; 8 chunks per retriever; RRF k=60;
top 5 injected; LLM: Gemini Flash Lite.

## Limitations
Single-run pilot. The validator checks syntax, not intent or authorization.

## License
MIT. See LICENSE.
