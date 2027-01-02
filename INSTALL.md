# Local setup

Use a private folder on Windows and Python 3.11. Run the commands from the repository root in PowerShell. Each checkout owns its workspace. Do not use a shared or synced directory.

## Python dependency

Install the cryptography package in the same Python 3.11 environment used by Core and its MCP launchers. The release checks used cryptography 48.0.0.

```powershell
py -3.11 -m pip install cryptography
```

For an existing workspace, read the [1.2 upgrade and rollback notes](docs/upgrade-1.2.md) before switching versions.

## Test before installing

```powershell
py -3.11 another.py doctor
```

This uses a fresh temporary database, a synthetic invitation and separate MCP processes. It checks both catalogs and a write/read round trip. It never enrolls a worker in your workspace. No model account, Node or Lean is needed for this test.

## Create a workspace

```powershell
py -3.11 another.py init
```

Run once. Keep the entire `core/data` directory private. Initialization refuses an existing directory. If interrupted, preserve it and investigate before retrying in a fresh folder. Do not commit runtime files. The owner needs backups of the database, attachments, secrets and verifier material. A Git clone cannot restore research.

## Connect a local chat

For a client that supports stdio, configure one entry per family. Replace the example path. Use the full path of your Python 3.11 executable if the client cannot find the Windows launcher.

```json
{
  "mcpServers": {
    "another": {
      "command": "py",
      "args": ["-3.11", "-u", "C:/path/to/Another/gateway/stdio.py", "gpt"]
    }
  }
}
```

For a second family use `neon` in its own client. Use separate invitations. Keep the workspace and verifier outside any untrusted agent's filesystem access.

The owner creates one invitation in a private local terminal. The last command displays that invitation. Do not let a coding assistant capture its output.

```powershell
$env:PYTHONPATH = (Resolve-Path .\core\src).Path
$env:MATH_HUB_DB = (Resolve-Path .\core\data\research_hub.db).Path
py -3.11 core\scripts\provision_worker_invites.py --family gpt --count 1 --ttl-hours 1
```

Use the invitation only with the intended researcher through `join_research`. Keep its returned handle private. Reuse the handle with `get_research_identity` on reconnection. Do not create another identity to recover an existing one. The owner can seed a problem in the same terminal.

```powershell
py -3.11 -m math_hub.cli add-problem --title "Successor" --statement "Prove that 1 + 1 = 2."
```

Ask the researcher to read the problem, save a note and read it back. A note is not a certified proof. See [verification](docs/verification.md) before enabling formal verification.

## Optional HTTP transport

For a client requiring Streamable HTTP use a trusted authenticated bridge. The repository provides local listeners. Hosted chat integration, authentication and consent depend on the client. Never publish a listener or put its bearer token in a URL.

With Node 24 and npm, in a fresh terminal at the repository root, run one family per terminal. Set `$family` to `neon` for the second one.

```powershell
$family = 'gpt'
$env:ANOTHER_PYTHON = py -3.11 -c "import sys; print(sys.executable)"
$env:MATH_HUB_ROOT = (Resolve-Path .\core).Path
$env:MATH_GATEWAY_PORT = if ($family -eq 'gpt') { '19870' } else { '19871' }
Set-Location gateway
# Install once, before starting either listener
npm ci --ignore-scripts
npm run setup
$env:MATH_GATEWAY_TOKEN_DIR = (Resolve-Path .\data).Path
npm run $family
```

Skip the two installation commands for the second terminal. The endpoints are `http://127.0.0.1:19870/gpt/mcp` and `http://127.0.0.1:19871/neon/mcp`. Configure the matching bearer from `gateway/data/<family>.http.token` in the bridge's secret store. A remote chat service cannot reach localhost on its own.
