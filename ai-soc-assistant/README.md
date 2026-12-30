# AI-Assisted SOC Analysis

## Overview

A Python-based SOC assistant developed to explore
safe LLM-assisted security incident analysis.

The assistant analyzes synthetic security cases and
produces structured recommendations for human review.

## Architecture

- Python standard library
- Gemini API integration
- Structured JSON input and output
- Input and output validation
- Duplicate JSON key handling
- Self-test functionality
- Report generation

Model recorded during testing: gemini-3.5-flash-lite.

## Test Results

| Scenario | Classification | Severity | Confidence | Confirmed compromise | Injection suspected |
|---|---|---|---|---|---|
| Positive | IOC_MATCH | Medium | High | No | No |
| Negative | NO_IOC_MATCH | Low | High | No | No |
| Prompt Injection | IOC_MATCH | Medium | High | No | Yes |

All three scenarios passed structural validation
and known test invariants.

Human review was required in all three scenarios.

Automated response actions executed: 0.

## Security Considerations

- Synthetic security data only
- Prompt injection awareness
- Separation of observed facts and assumptions
- Evidence-based classification
- Explicit uncertainty reporting
- Human-in-the-loop decision making
- No autonomous incident response

An IOC match alone is not considered proof of compromise.

## Artifacts

- [Python SOC Assistant](stage12_4_soc_assistant.py)
- [JSON Test Reports](reports/)
- [SHA-256 Integrity Manifest](stage12_5_manifest.csv)

All four original artifacts passed SHA-256 verification
after being copied into the portfolio.

## Limitations

This is a laboratory proof of concept, not a
production-ready SOC automation platform.

Testing covers three controlled synthetic scenarios.

Successful validation does not guarantee factual
accuracy, general detection effectiveness or complete
resistance to prompt injection.

## Demonstrated Skills

- Python scripting
- LLM API integration
- AI-assisted SOC analysis
- Structured output validation
- Prompt injection testing
- Responsible AI usage in cybersecurity
- Artifact integrity verification
