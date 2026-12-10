## Table of Contents: CTF 13 — AI Systems Security

### Pretraining — Vocabulary, Maps, and the Attacker's Lens

- From Code Injection to Prompt Injection: Why the Old Mental Model Under-Fits
- Reading the Reference Maps: OWASP LLM Top 10 (2026) and Agentic Top 10 (2025)
- Attacking What You Built: HTTP Interception for Chat/Agent Endpoints
- Triage for AI-Security Challenges

### Mapping the Trust Boundary

- The Trust Boundary in an LLM-Integrated App
- Direct vs. Indirect Injection Channel Mapping
- Mapping a Real App's Boundary — Worked Walkthrough (EchoLeak)

### Separating the Threat Classes

- Prompt Injection vs. Jailbreaking — Different Bugs, Different Fixes
- The Tool-Abuse Surface as a Third Class
- Failed Hypothesis Lab — Is It the Same Bug?

### Reconnaissance on a Live LLM App

- Enumerating the Attack Surface — System Prompt, RAG Ingestion, Tool Grants
- Reading Tool-Call Transcripts at the Wire Level
- Stop-and-Retriage Checklist for Recon

### Direct Prompt Injection — Payload Construction

- Instruction-Hierarchy Confusion Payloads
- Delimiter and Context-Overflow Tricks
- Building and Testing a Reproducible Payload Against a Retired Target

### Indirect / Data-Channel Injection

- The RAG/Tool-Output Channel as Attacker-Controlled Data
- Case Study — EchoLeak's Indirect Channel in Detail
- Testing an Indirect Payload Against a Retrieval Pipeline

### Tool-Call and Agentic Abuse

- Excessive Agency and the Agent Goal Hijack Pattern
- Case Study — Code-Execution Tool Chains (LangChain CVE-2023-29374 / CVE-2023-36095)
- The Lethal Trifecta as a Design Checklist

### Evasion, Multi-Turn, and the Jailbreak Boundary

- Multi-Turn Drip Attacks — Crescendo as the Jailbreak-Class Contrast
- Encoding and Obfuscation Evasion
- Timeboxed Evasion Triage

### Mitigations and the Unaided Capstone

- Architectural Mitigations — Privilege Separation and the Dual LLM / CaMeL Lineage
- Matching Mitigation to Mechanism
- Capstone — Unaided End-to-End Exercise
