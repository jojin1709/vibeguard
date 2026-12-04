---
name: False Positive Report
about: Report a rule that triggered on safe code
title: '[False Positive] VGXXX: '
labels: ['false-positive', 'triage']
assignees: ''
---

**Rule ID**
Which rule triggered? (e.g., `VG003`)

**VibeGuard Version & Command**
Output of `vibeguard --version` and the command you ran.

**Code Snippet (Sanitized)**
Paste the minimal code/SQL/config snippet that triggered the false positive (please redact any real secrets).

```ts
// Paste minimal snippet here
```

**Why is this safe?**
Explain why this pattern is protected in your app (e.g., auth middleware applied in `middleware.ts`, public intentional endpoint, etc.).
