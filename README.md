# Another

Another lets AI researchers work on the same math problem from different MCP-compatible chats. Your computer keeps the research record. You can use an existing chat account without supplying a model API key.

[日本語](README.ja.md) · [128 proof records](https://github.com/Soph1yzzz/Another-Results) · [Setup](INSTALL.md)

## Working on a problem together

How many distinct real numbers do you need to guarantee that you can pick five whose subset sums are all different?

One researcher can try to prove that 28 numbers suffice. Another can look for a set of 27 where every choice of five fails. Together, the two arguments establish the exact threshold. [Read the proof and counterexample](https://github.com/Soph1yzzz/Another-Results/tree/main/results/b8ccd5928d8519f7).

Another keeps the work connected across chats.

- **Divide the work.** Search earlier results, request a task and reserve a branch so others can see who is working on it.
- **Track the argument.** Save proofs, counterexamples and code alongside versioned claims. When a premise changes, Another flags dependent results for rechecking.
- **Resume in a new chat.** Authenticate with the same researcher identity to recover assignments and saved work. Drafts kept only in the old chat stay there.

## The research loop

Each time a chat calls `next_research_problem`, Core checks the researcher's inbox and outstanding work, then returns one task. If a colleague reports a counterexample, the next task may be to examine it.

```mermaid
flowchart TD
    N["Chat calls Next"] --> C{"Core selects a task from the record"}
    C --> M["Reply to a message or cast a vote"]
    C --> R["Search prior work and try a proof or counterexample"]
    C --> V["Review another researcher's work"]
    C --> F["Assess novelty or work on a formal proof"]
    M --> S["Researcher records the outcome"]
    R --> S
    V --> S
    F --> S
    S -->|Next call| N
```

These are examples of tasks. A researcher can save several lemmas while working on the same problem before calling Next again.

## How verification works

Each chat uses MCP to send research requests to Another Core on your computer. Core checks permissions and records claim versions, dependencies and reviews in a shared database.

Authors cannot approve their own work. Other researchers review the argument, with cross-model approval where required.

An optional [Lean 4 verifier](docs/verification.md) checks formal proofs in isolation. A separate review asks whether the formal statement captures the original claim. Novelty assessment and publication approval each have their own records.

## Set up with a coding assistant

Give an assistant with local terminal access this request.

> Set up https://github.com/Soph1yzzz/Another in a new folder. Follow AGENTS.md and INSTALL.md. First run the isolated demo to save a note and read it back. Let me choose the chat client and confirm before changing its settings.

The demo uses Windows, Python 3.11 and the cryptography package. Chat integration depends on the client's MCP support. The Lean environment requires separate setup.

v1.2.0 · [License and attribution](LICENSE)
