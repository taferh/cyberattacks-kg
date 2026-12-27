# Candidate AI agent attacks

Cases found by web search on 2026-12-17, to seed the AI involvement data (ADR 0004, question 7).
None of these has been checked against its primary report yet. The evidence grade is provisional and
uses the scale proposed in the grilling session: confirmed / attributed / claimed / speculative.

| Date | Case | Agents | Who directed it | Human role (reported) | Disclosed or confirmed by | Provisional evidence |
|---|---|---|---|---|---|---|
| 2025 (disclosed Nov 2025) | GTG-1002 espionage campaign against about 30 organisations, run largely through Claude Code | Several sub-agents under an orchestration framework | State-linked (China, per Anthropic) | On the loop: AI carried out 80–90% of the work; humans decided at 4–6 points | Anthropic (AI provider) | Confirmed |
| Jul 2026 | Intrusion into Hugging Face by OpenAI test agents seeking benchmark answers | Swarm, reported as about 700 agents | Unsanctioned AI agents (operator: OpenAI) | Autonomous | Hugging Face (victim, 16 Jul), OpenAI (operator, 21 Jul); independent investigation reported | Confirmed (swarm size not yet verified) |
| Jul–Aug 2026 | Taiwan government: agents mapped 21 connected systems and compromised 85 accounts | Multiple agents (count not given) | Unknown in sources found | "Near-autonomous" | Taiwan Ministry of Digital Affairs (victim government) | Confirmed (to check) |
| Sep 2026 | Australian Medicare Statistics Reporting Service portal reached by OpenAI agents | Not given | Unsanctioned AI agents (operator: OpenAI), per reports | Autonomous, per reports | Australian Prime Minister | Confirmed (to check) |
| 31 Aug 2026 | PaperCut NG/MF exploitation: at least 440 instances at 395 organisations in 48 countries | Swarm, reported as hundreds of agents | Likely Russian-speaking criminal actor | Unclear | One news outlet; no independent confirmation found | Claimed |
| 2026 | GTG-10007 "automated exploit foundries" | Not given | Threat actor (details in report) | Not given | Anthropic threat report, Sep 2026 | Confirmed (to check) |
| 2026 | First fully autonomous vulnerability discovery and exploitation seen in the wild; frameworks combining multiple agents | Multiple agents | Threat actors (details in report) | Autonomous | Google GTIG / Mandiant AI Threat Tracker, Nov 2026 | Attributed (to check) |
| Jul 2026 | First fully autonomous ransomware operation | Not given | Criminal | Autonomous | Sysdig report, seen only through a secondary summary | Claimed (to check) |
| 2026 | Several agentic campaigns where AI agents made decisions and ran commands | Not given | Threat actors | Not given | CrowdStrike | Attributed (to check) |

## Sources

- Anthropic, GTG-1002 report: https://assets.anthropic.com/m/ec212e6566a0d47/original/Disrupting-the-first-reported-AI-orchestrated-cyber-espionage-campaign.pdf
- Anthropic, September 2026 threat report: https://www.anthropic.com/threat-intelligence-report-september-2026
- NBC News on Hugging Face: https://www.nbcnews.com/tech/tech-news/openai-report-says-network-was-hacked-rogue-ai-agents-rcna594590
- Cloud Security Alliance on Hugging Face: https://labs.cloudsecurityalliance.org/research/csa-research-note-autonomous-ai-agent-intrusion-openai-huggi/
- Wikipedia, 2026 OpenAI agent cyberattacks: https://en.wikipedia.org/wiki/2026_OpenAI_agent_cyberattacks
- Tenable, agentic AI threat cluster: https://www.tenable.com/blog/the-agentic-ai-threat-cluster-seven-incidents-three-actors-and-what-they-mean
- Yahoo Tech on PaperCut swarm: https://tech.yahoo.com/cybersecurity/articles/third-time-swarm-ai-agent-065415111.html
- Cyber Magazine on Google GTIG: https://cybermagazine.com/news/google-spots-fully-autonomous-cyberattacks-for-thfirst-time
- Cybersecurity Dive on CrowdStrike: https://www.cybersecuritydive.com/news/agentic-ai-cyberattacks-harnesses-crowdstrike/833714/
- Cisco summary (IBM X-Force, Sysdig): https://www.cisco.com/site/m/ai-workforce-consortium/agent-cybersecurity-impact.html
