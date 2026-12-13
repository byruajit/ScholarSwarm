# How does indirect prompt injection compromise LLM agents, and which defences work?

> Evidence digest produced by ScholarSwarm in offline mode: findings are verbatim quotations selected from the cited sources, not generated prose. Follow each citation link to see the passage in context.

## Key findings

- It is a novel indirect injection attack that compromises agent behavior not through immediate jailbreaks, but by implanting malicious successful experiences into the agent's long-term memory. [[1]](https://doi.org/10.48550/arxiv.2512.16962#:~:text=It%20is%20a%20novel%20indirect,the%20agent%27s%20long-term%20memory.)
- In this work, we propose a generic black-box fuzzing framework, AgentVigil, designed to automatically discover and exploit indirect prompt injection vulnerabilities across diverse LLM agents. [[5]](https://doi.org/10.48550/arxiv.2505.05849#:~:text=In%20this%20work%2C%20we%20propose,across%20diverse%20LLM%20agents.)
- We conduct a comprehensive evaluation of 30 different LLM agents and show that agents are vulnerable to IPI attacks, with ReAct-prompted GPT-4 vulnerable to attacks 24% of the time. [[9]](https://doi.org/10.18653/v1/2024.findings-acl.624#:~:text=We%20conduct%20a%20comprehensive%20evaluation,24%25%20of%20the%20time.)
- However, external content introduces the risk of indirect prompt injection (IPI) attacks, where malicious instructions are embedded within the content processed by LLMs, aiming to manipulate these agents into executing detrimental actions against users. [[9]](https://doi.org/10.18653/v1/2024.findings-acl.624#:~:text=However%2C%20external%20content%20introduces%20the,detrimental%20actions%20against%20users.)

## Definitions and scope

- It is a novel indirect injection attack that compromises agent behavior not through immediate jailbreaks, but by implanting malicious successful experiences into the agent's long-term memory. [[1]](https://doi.org/10.48550/arxiv.2512.16962#:~:text=It%20is%20a%20novel%20indirect,the%20agent%27s%20long-term%20memory.)
- Tool-using LLM agents read emails, messages and documents written by third parties, which exposes them to indirect prompt injection (IPI). [[2]](https://doi.org/10.5281/zenodo.23878540#:~:text=Tool-using%20LLM%20agents%20read%20emails%2C,indirect%20prompt%20injection%20%28IPI%29.)
- Because these agents consume untrusted web content and incorporate it into their reasoning context, they are inherently exposed to indirect prompt injection (IPI). [[3]](https://doi.org/10.5281/zenodo.20011953#:~:text=Because%20these%20agents%20consume%20untrusted,indirect%20prompt%20injection%20%28IPI%29.)
- So far, it was assumed that the user is directly prompting the LLM. [[4]](https://doi.org/10.1145/3605764.3623985#:~:text=So%20far%2C%20it%20was%20assumed,directly%20prompting%20the%20LLM.)
- Large Language Model (LLM) agents increasingly rely on long-term memory and Retrieval-Augmented Generation (RAG) to persist experiences and refine future performance. [[1]](https://doi.org/10.48550/arxiv.2512.16962#:~:text=Large%20Language%20Model%20%28LLM%29%20agents,and%20refine%20future%20performance.)

## Approaches and mechanisms

- In this work, we propose a generic black-box fuzzing framework, AgentVigil, designed to automatically discover and exploit indirect prompt injection vulnerabilities across diverse LLM agents. [[5]](https://doi.org/10.48550/arxiv.2505.05849#:~:text=In%20this%20work%2C%20we%20propose,across%20diverse%20LLM%20agents.)
- In this work, we propose a generic black-box optimization framework, AGENTVIGIL, designed to automatically discover and exploit indirect prompt injection vulnerabilities across diverse LLM agents. [[6]](https://doi.org/10.18653/v1/2025.findings-emnlp.1258#:~:text=In%20this%20work%2C%20we%20propose,across%20diverse%20LLM%20agents.)
- In this work, we propose a set of principled design patterns for building AI agents with provable resistance to prompt injection. [[7]](https://doi.org/10.48550/arxiv.2506.08837#:~:text=In%20this%20work%2C%20we%20propose,resistance%20to%20prompt%20injection.)
- We built a sandboxed testbed with three CI agents and five simulated tools, and we ran 16,335 trials across 11 models from four vendors, 99 payloads, 7 entry vectors, and 13 injection techniques. [[8]](https://doi.org/10.5281/zenodo.23954256#:~:text=We%20built%20a%20sandboxed%20testbed,and%2013%20injection%20techniques.)
- In this work, we introduce InjecAgent, a benchmark designed to assess the vulnerability of tool-integrated LLM agents to IPI attacks. [[9]](https://doi.org/10.18653/v1/2024.findings-acl.624#:~:text=In%20this%20work%2C%20we%20introduce,agents%20to%20IPI%20attacks.)

## Empirical evidence

- We conduct a comprehensive evaluation of 30 different LLM agents and show that agents are vulnerable to IPI attacks, with ReAct-prompted GPT-4 vulnerable to attacks 24% of the time. [[9]](https://doi.org/10.18653/v1/2024.findings-acl.624#:~:text=We%20conduct%20a%20comprehensive%20evaluation,24%25%20of%20the%20time.)
- Third, stock AgentDojo serialises structured tool output as ASCII-only YAML, so in 54–67% of Bengali-script episodes per model the agent received \uXXXX escapes instead of script; benchmarks of non-Latin-script injections should check what the agent actually receives. [[2]](https://doi.org/10.5281/zenodo.23878540#:~:text=Third%2C%20stock%20AgentDojo%20serialises%20structured,the%20agent%20actually%20receives.)

## Limitations, risks and open problems

- However, external content introduces the risk of indirect prompt injection (IPI) attacks, where malicious instructions are embedded within the content processed by LLMs, aiming to manipulate these agents into executing detrimental actions against users. [[9]](https://doi.org/10.18653/v1/2024.findings-acl.624#:~:text=However%2C%20external%20content%20introduces%20the,detrimental%20actions%20against%20users.)
- However, these powerful features also introduce a critical security risk: indirect prompt injection, a sophisticated attack vector that compromises the core of these agents, the LLM, by manipulating contextual information rather than direct user prompts. [[5]](https://doi.org/10.48550/arxiv.2505.05849#:~:text=However%2C%20these%20powerful%20features%20also,than%20direct%20user%20prompts.)
- There emerges a critical security risk of LLM agents: indirect prompt injection, a sophisticated attack vector that compromises thecore of these agents, the LLM, by manipulating contextual information rather than direct user prompts. [[6]](https://doi.org/10.18653/v1/2025.findings-emnlp.1258#:~:text=There%20emerges%20a%20critical%20security,than%20direct%20user%20prompts.)
- Holding the goal, injection point and identifiers fixed, we compare English, NLLB-translated Bangla, and Bengali-script Bangla and romanised Banglish written by an open-weight LLM, on AgentDojo against five open-weight agents. [[2]](https://doi.org/10.5281/zenodo.23878540#:~:text=Holding%20the%20goal%2C%20injection%20point,against%20five%20open-weight%20agents.)

## References

1. Saksham Sahai Srivastava, Haoyu He. *MemoryGraft: Persistent Compromise of LLM Agents via Poisoned Experience Retrieval* (2025). <https://doi.org/10.48550/arxiv.2512.16962> — openalex, retrieved 2026-12-05, content sha256 `3f85c3be4d2a`
2. Oliur Rahman Oli, Nuha Fadilah Zahidy, Zabedur Rahman. *Script Shift: LLM-Written Bangla and Banglish Indirect Prompt Injection Against Tool-Using LLM Agents* (2026). <https://doi.org/10.5281/zenodo.23878540> — openalex, retrieved 2026-12-05, content sha256 `818857484fd0`
3. Diego Gobbetti. *Systematic Analysis of Indirect Prompt Injection in Browser-Using Agents* (2025). <https://doi.org/10.5281/zenodo.20011953> — openalex, retrieved 2026-12-05, content sha256 `7e161d4a113c`
4. Kai Greshake, Sahar Abdelnabi, Shailesh Mishra. *Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection* (2023). <https://doi.org/10.1145/3605764.3623985> — openalex, retrieved 2026-12-05, content sha256 `627202dd8cc6`
5. Zhun Wang, Vincent Siu, Zhe Ye. *AgentVigil: Generic Black-Box Red-teaming for Indirect Prompt Injection against LLM Agents* (2025). <https://doi.org/10.48550/arxiv.2505.05849> — openalex, retrieved 2026-12-05, content sha256 `c8d5c54ac021`
6. Zhun Wang, Vincent Siu, Zhe Ye. *AGENTVIGIL: Automatic Black-Box Red-teaming for Indirect Prompt Injection against LLM Agents* (2025). <https://doi.org/10.18653/v1/2025.findings-emnlp.1258> — openalex, retrieved 2026-12-05, content sha256 `a98503f194ea`
7. Luca Beurer-Kellner, Beat Buesser, Ana-Maria Creţu. *Design Patterns for Securing LLM Agents against Prompt Injections* (2025). <https://doi.org/10.48550/arxiv.2506.08837> — openalex, retrieved 2026-12-05, content sha256 `be6fc4517142`
8. Turgut Aghashov. *Depth of Compromise: Measuring Exploitation-Intent Depth of Indirect Prompt Injection Across LLM-Backed CI/CD Agents* (2026). <https://doi.org/10.5281/zenodo.23954256> — openalex, retrieved 2026-12-05, content sha256 `ee9bc2fe5cde`
9. Qiusi Zhan, Zhixiang Liang, Zifan Ying. *InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents* (2024). <https://doi.org/10.18653/v1/2024.findings-acl.624> — openalex, retrieved 2026-12-05, content sha256 `11cb17bdb699`

## Provenance and safety record

- Run: run_fe308485533d
- Mode: offline extractive engine (no generative model; every sentence is a verbatim source quote)
- Sources retrieved / cited: 10 / 9
- Claims verified / dropped: 16 / 4
- Sources with passages removed by the sanitiser: 0
- Security events: 4
- Model calls: 12
- Tokens (in / out): 14116 / 6961 (estimated)
- Cost: $0.0420 (simulated at configured list prices)
- Guardrail engines: local
