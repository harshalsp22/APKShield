# Threat model (short)
- Malicious upload: zip-bomb/size/path checks; static parsing only; run API in a container with no secrets.
- Poisoning the campaign graph: indicators only count with consent; bank push needs API key; add rate limits and review queue before production.
- Evasion: packed/obfuscated apps raise PACKED reason; dynamic sandbox is the roadmap answer.
- False positives: genuine registry short-circuits to Safe only if package AND cert (once filled) match.
