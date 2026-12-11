# Limitations (Working on making it better)

- **No authentication, by design.** It is a single-user local tool. The server binds to 127.0.0.1 only; do not expose it on a network.
- **Live monitoring is Windows-only and local.** It reads this computer's event logs (Security needs administrator). Other machines are covered by importing their log files.
- **No automatic response.** Approved actions produce exact steps (firewall rule, password reset, ...) for you to apply; CUSTOS changes nothing itself.
- **Benchmark is self-made.** Precision and recall are measured on labelled sample events written alongside the rules. They say nothing about accuracy on real logs; expect to tune rules for your environment.
- **Detection scope** is a handful of rules for the demo scenarios. It rescans all events on each ingestion, suited to thousands of events, not millions.
- **Confidence values** are heuristics, not calibrated probabilities.
- **LLM grounding checks** cover IP addresses and ATT&CK IDs only.
- **Threat intelligence** is a small local seed, with no external feeds.
- **Analyst feedback** is recorded and reported but does not retrain detection.
- **UI** is designed for desktop and tablet; phones are not a target.
- **shadcn/ui** components are hand-written in the shadcn pattern (Radix + CVA); `components.json` is included so the CLI can add more.
- **Schema migrations** are not included; delete the database after changing models.
