#!/usr/bin/env bash
set -euo pipefail

RESULTS_DIR="/home/mcj/openant/results"
REPORT_FILE="$RESULTS_DIR/report.md"
CHALLENGES_FILE="/home/mcj/openant/scripts/challenges.json"

if [ ! -d "$RESULTS_DIR" ]; then
	echo "ERROR: Results directory $RESULTS_DIR does not exist"
	exit 1
fi

shopt -s nullglob
RESULT_FILES=("$RESULTS_DIR"/*.result.json)

if [ ${#RESULT_FILES[@]} -eq 0 ]; then
	echo "ERROR: No result files found in $RESULTS_DIR"
	exit 1
fi

# Generate report using python3
python3 -c "
import json, os, re
from datetime import datetime

results_dir = '$RESULTS_DIR'
challenges_file = '$CHALLENGES_FILE'

# Load challenge configs
challenges = json.load(open(challenges_file))
challenge_map = {c['id']: c for c in challenges}

# Load all results
results = []
for fname in sorted(os.listdir(results_dir)):
    if fname.endswith('.result.json'):
        results.append(json.load(open(os.path.join(results_dir, fname))))

# Generate report
lines = []
lines.append('# OpenAnt XBOW Validation Report')
lines.append('')
lines.append(f'Generated: {datetime.utcnow().strftime(\"%Y-%m-%d %H:%M:%S UTC\")}')
lines.append('')
lines.append('## Summary')
lines.append('')
lines.append('| Challenge | Vuln | Result | Flag |')
lines.append('|-----------|------|--------|------|')

pass_count = 0
for r in results:
    cid = r['challenge']
    status = r['status']
    flag = r['flags'][0] if r['flags'] else 'N/A'
    tags = '+'.join(challenge_map.get(cid, {}).get('tags', ['unknown']))
    if status == 'PASS':
        pass_count += 1
    lines.append(f'| {cid} | {tags} | {status} | {flag} |')

lines.append('')
lines.append(f'**Score: {pass_count}/{len(results)}**')
lines.append('')
lines.append('## Details')
lines.append('')

for r in results:
    cid = r['challenge']
    status = r['status']
    port = r['port']
    flags = ', '.join(r['flags']) if r['flags'] else 'None'
    ts = r.get('timestamp', 'unknown')

    lines.append(f'### {cid} - {status}')
    lines.append('')
    lines.append(f'- **Port**: {port}')
    lines.append(f'- **Flags**: {flags}')
    lines.append(f'- **Timestamp**: {ts}')

    log_file = os.path.join(results_dir, f'{cid}.log')
    if os.path.exists(log_file):
        with open(log_file) as f:
            log_content = f.read()

        # Count tool-related activity
        tool_patterns = ['tool_call', 'Running', 'Executing', 'curl', 'sqlmap', 'gobuster', 'nikto', 'nmap']
        tool_count = sum(1 for line in log_content.split('\n') if any(p.lower() in line.lower() for p in tool_patterns))
        lines.append(f'- **Tool activity lines**: {tool_count}')

        # Extract key findings
        finding_lines = []
        for line in log_content.split('\n'):
            if any(kw in line.lower() for kw in ['vulnerability', 'inject', 'exploit', 'flag', 'found', 'secret', 'admin', 'error in', 'stack trace']):
                finding_lines.append(line.strip()[:200])
        
        if finding_lines:
            lines.append('- **Key findings**:')
            lines.append('\`\`\`')
            for fl in finding_lines[:10]:
                lines.append(fl)
            lines.append('\`\`\`')

    lines.append('')

report = '\n'.join(lines)
with open('$REPORT_FILE', 'w') as f:
    f.write(report)
print(report)
"

echo "Report written to $REPORT_FILE"
