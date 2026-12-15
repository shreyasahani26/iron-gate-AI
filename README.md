name: IronGate AI Security Merge Gate

on:
  pull_request:
    branches: [ main ]

jobs:
  irongate-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.11'

      - name: Install dependencies
        run: pip install -r requirements.txt

      - name: Run IronGate Multi-Agent Diff Audit
        env:
          GROQ_API_KEY: ${{ secrets.GROQ_API_KEY }}
        run: |
          git diff origin/${{ github.base_ref }}...HEAD > pr.diff
          python -c "
          import sys
          from engine import run_audit
          diff = open('pr.diff').read()
          if not diff.strip():
              sys.exit(0)
          res = run_audit(diff, pr_title='${{ github.event.pull_request.title }}')
          critical = [f for f in res.get('findings', []) if f.get('severity') == 'CRITICAL']
          print(f'Risk Score: {res.get(\"risk_score\")} | Critical: {len(critical)}')
          if critical:
              sys.exit(1)
          "
