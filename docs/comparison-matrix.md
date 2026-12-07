```mermaid
---
title: openswarm vs Strix vs Tool Servers — Comparison Matrix
---

flowchart TB

classDef header fill:#111827,color:white,stroke:#000,stroke-width:2px
classDef openswarm fill:#0f3460,color:white,stroke:#16213e
classDef strix fill:#533483,color:white,stroke:#1a1a2e
classDef tools fill:#374151,color:white,stroke:#555
classDef feature fill:#eeeeee,color:#111,stroke:#999


%% HEADER

F[FEATURE]:::header
S[🟢 SWARM<br/>Autonomous Security Platform]:::header
X[🔴 STRIX<br/>Security Coding Agent]:::header
T[⚪ GENERIC MCP TOOL SERVERS<br/>Raw tool access, no methodology layer]:::header


F --- S --- X --- T


%% MATRIX MACRO

A1[Agents]:::feature
A2[146 agents + 23 OpenCode built-in (merged to 153)<br/>75 Hunt<br/>18 Pipeline<br/>53 Specialty]:::openswarm
A3[Dynamic sub-agents<br/>Task spawned<br/>Max 5 skills]:::strix
A4[No agents<br/>Tool execution only]:::tools


B1[Methodology]:::feature
B2[WSTG aligned<br/>109 tests<br/>13 phase pipeline<br/>Gate validation]:::openswarm
B3[Ad-hoc workflow<br/>No standard methodology]:::strix
B4[No workflow<br/>LLM decides tools]:::tools


C1[Reasoning Engine]:::feature
C2[DeepThink<br/>9 triggers<br/>Failure analysis]:::openswarm
C3[No reasoning layer]:::strix
C4[None]:::tools


D1[Research]:::feature
D2[CVE + disclosure research<br/>Phase 9 exploitation loop]:::openswarm
D3[None]:::strix
D4[CVE lookup only]:::tools


E1[WAF Bypass]:::feature
E2[18 agents<br/>Vendor + evasion strategies]:::openswarm
E3[Generic SQLi/XSS bypass]:::strix
E4[None]:::tools


F1[Coverage]:::feature
F2[Coverage matrix<br/>90% gate<br/>Auto redispatch]:::openswarm
F3[None]:::strix
F4[None]:::tools


G1[Knowledge Graph]:::feature
G2[Auto chaining<br/>7 attack patterns<br/>CVSS + hop scoring]:::openswarm
G3[Manual correlation rules]:::strix
G4[None]:::tools


H1[False Positive Control]:::feature
H2[11 Question Gate<br/>Regression suite<br/>1% threshold]:::openswarm
H3[Sandbox validation only]:::strix
H4[None]:::tools


I1[Evidence Collection]:::feature
I2[Screenshots<br/>HAR<br/>Playwright<br/>Browser automation]:::openswarm
I3[PoC + Caido proxy]:::strix
I4[None]:::tools


J1[Reporting]:::feature
J2[HackerOne<br/>Bugcrowd<br/>CVSS 3.1 reports]:::openswarm
J3[PR comments<br/>CI reports]:::strix
J4[Basic MD/HTML]:::tools


K1[Auto Fix]:::feature
K2[Detection only]:::openswarm
K3[Merge-ready PRs<br/>Auto fix + retest]:::strix
K4[None]:::tools


L1[MCP Tools]:::feature
L2[99 tools<br/>Scanner<br/>Browser<br/>Fuzzer<br/>Report engine]:::openswarm
L3[23 proxied tools<br/>Caido + Sandbox]:::strix
L4[80-300+ tools<br/>Entire arsenal exposed at once]:::tools


M1[Skills]:::feature
M2[102 skills<br/>Auto loaded]:::openswarm
M3[30-40 skills<br/>5 per agent]:::strix
M4[None]:::tools


N1[Enterprise Coverage]:::feature
N2[M365<br/>Okta<br/>VPN<br/>Cloud IAM<br/>APK<br/>Web3]:::openswarm
N3[Limited skills]:::strix
N4[Tool dependent]:::tools


O1[Deployment]:::feature
O2[Self hosted MCP<br/>OpenCode]:::openswarm
O3[CLI + SaaS platform]:::strix
O4[Docker MCP servers]:::tools


P1[License]:::feature
P2[Proprietary]:::openswarm
P3[Apache 2.0]:::strix
P4[MIT / Apache 2.0]:::tools


%% ROW CONNECTIONS

A1 --- A2 --- A3 --- A4
B1 --- B2 --- B3 --- B4
C1 --- C2 --- C3 --- C4
D1 --- D2 --- D3 --- D4
E1 --- E2 --- E3 --- E4
F1 --- F2 --- F3 --- F4
G1 --- G2 --- G3 --- G4
H1 --- H2 --- H3 --- H4
I1 --- I2 --- I3 --- I4
J1 --- J2 --- J3 --- J4
K1 --- K2 --- K3 --- K4
L1 --- L2 --- L3 --- L4
M1 --- M2 --- M3 --- M4
N1 --- N2 --- N3 --- N4
O1 --- O2 --- O3 --- O4
P1 --- P2 --- P3 --- P4
```
