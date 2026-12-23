---
'@mastra/core': minor
---

Added `PatronusPrivacyProcessor`, `PatronusSecurityProcessor` and `PatronusModerationProcessor`. They check user messages, tool results and the final answer locally on the CPU with the optional `@patronus-protect/ark-core` package: masking personal data and secrets, and stopping prompt attacks and toxic or harmful content.
