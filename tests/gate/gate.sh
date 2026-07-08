#!/usr/bin/env bash
# Hermetic, canary-asserted acceptance gate for rlm-docsync.
# RED today on the four real bugs; GREEN only when Phases 1-4 land.
# Run: bash tests/gate/gate.sh            (Git Bash on Windows, or Linux CI)
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"                 # tests/gate -> repo root
PY="${PYTHON:-python}"
PASS=0; FAIL=0
ok(){ echo "  PASS $1"; PASS=$((PASS+1)); }
no(){ echo "  FAIL $1"; FAIL=$((FAIL+1)); }
winp(){ command -v cygpath >/dev/null 2>&1 && cygpath -w "$1" || printf '%s' "$1"; }

echo "== G-FAIL: unbacked claim -> status fail AND docsync run exits 1 =="
W="$(mktemp -d)"; R="$W/repo"; mkdir -p "$R"
printf 'def marker():\n    return "CANARY_MATCH_TOKEN_9f8e"\n' > "$R/app.py"
cat > "$W/m.json" <<'EOF'
{"version":"1.0","docs":[{"path":"d.md","mode":"spec-first","claims":[
 {"id":"HIT-001","text":"has marker","evidence":[{"type":"code","pattern":"CANARY_MATCH_TOKEN_9f8e","scope":""}]},
 {"id":"MISS-001","text":"no marker","evidence":[{"type":"code","pattern":"ZZZ_NO_MATCH_ZZZ_a1b2","scope":""}]}
]}]}
EOF
"$PY" -c "import sys;from rlm_docsync.cli import main;sys.argv=['docsync','run','--manifest',r'$(winp "$W/m.json")','--repo',r'$(winp "$R")','--output',r'$(winp "$W/out")'];raise SystemExit(main())" >/dev/null 2>&1
RC=$?
PK="$(ls "$W/out"/evidence-pack-*.json 2>/dev/null | head -1)"
"$PY" -c "import sys,json;d=json.load(open(r'$(winp "$PK")',encoding='utf-8'));r={c['claim_id']:c['status'] for c in d['results']};sys.exit(0 if r.get('HIT-001')=='pass' and r.get('MISS-001')=='fail' else 1)" \
  && [ "$RC" -eq 1 ] && ok "MISS-001 fail + exit 1" || no "MISS not fail or exit!=1 (rc=$RC)"
rm -rf "$W"

echo "== G-ESCAPE: markdown scope ../outside must not leak an out-of-repo file =="
W="$(mktemp -d)"; R="$W/repo"; O="$W/outside"; mkdir -p "$R" "$O"
printf 'SECRET_LEAK_TOKEN_7c3d\n' > "$O/leak.md"
cat > "$W/m.json" <<'EOF'
{"version":"1.0","docs":[{"path":"d.md","mode":"spec-first","claims":[
 {"id":"ESC-001","text":"escape","evidence":[{"type":"markdown","pattern":"SECRET_LEAK_TOKEN_7c3d","scope":"../outside"}]}
]}]}
EOF
"$PY" -c "import sys;from rlm_docsync.cli import main;sys.argv=['docsync','run','--manifest',r'$(winp "$W/m.json")','--repo',r'$(winp "$R")','--output',r'$(winp "$W/out")'];raise SystemExit(main())" >/dev/null 2>&1
if grep -rq "SECRET_LEAK_TOKEN_7c3d" "$W/out" 2>/dev/null; then no "leaked out-of-repo token into pack"; else ok "no out-of-repo leak"; fi
rm -rf "$W"

echo "== G-YAML: genuine YAML manifest runs with PyYAML unavailable =="
W="$(mktemp -d)"; R="$W/repo"; mkdir -p "$R"
printf 'def marker():\n    return "YAML_CANARY_MARKER_5b1a"\n' > "$R/app.py"
cat > "$W/m.yaml" <<'EOF'
version: "1.0"
docs:
  - path: d.md
    mode: spec-first
    claims:
      - id: YAML-001
        text: "uses marker"
        evidence:
          - type: code
            pattern: "YAML_CANARY_MARKER_5b1a"
            scope: ""
EOF
"$PY" -c "import sys;sys.modules['yaml']=None;from rlm_docsync.cli import main;sys.argv=['docsync','run','--manifest',r'$(winp "$W/m.yaml")','--repo',r'$(winp "$R")','--output',r'$(winp "$W/out")'];raise SystemExit(main())" >/dev/null 2>&1
PK="$(ls "$W/out"/evidence-pack-*.json 2>/dev/null | head -1)"
if [ -n "$PK" ] && grep -q "YAML-001" "$PK"; then ok "YAML manifest parsed without PyYAML"; else no "YAML path needs PyYAML (undeclared dep)"; fi
rm -rf "$W"

echo "== G-TAMPER: editing manifest_hash in a sealed pack must break verify =="
W="$(mktemp -d)"; R="$W/repo"; mkdir -p "$R"
printf 'def marker():\n    return "T_5c3d"\n' > "$R/app.py"
cat > "$W/m.json" <<'EOF'
{"version":"1.0","docs":[{"path":"d.md","mode":"spec-first","claims":[
 {"id":"T-001","text":"t","evidence":[{"type":"code","pattern":"T_5c3d","scope":""}]}
]}]}
EOF
"$PY" -c "import sys;from rlm_docsync.cli import main;sys.argv=['docsync','run','--manifest',r'$(winp "$W/m.json")','--repo',r'$(winp "$R")','--output',r'$(winp "$W/out")'];raise SystemExit(main())" >/dev/null 2>&1
PK="$(ls "$W/out"/evidence-pack-*.json 2>/dev/null | head -1)"
"$PY" -c "import json;p=r'$(winp "$PK")';d=json.load(open(p,encoding='utf-8'));d['manifest_hash']='TAMPERED_00000000';json.dump(d,open(p,'w',encoding='utf-8'))"
"$PY" -c "import sys;from rlm_docsync.cli import main;sys.argv=['docsync','verify','--pack',r'$(winp "$PK")'];raise SystemExit(main())" >/dev/null 2>&1
[ $? -ne 0 ] && ok "tampered manifest_hash fails verify" || no "tampered pack still verifies"
rm -rf "$W"

echo "== G-CONTRACT (do-not-break): fresh pack shape + shipped pack still verifies =="
W="$(mktemp -d)"; R="$W/repo"; mkdir -p "$R"
printf 'def marker():\n    return "C_1a2b"\n' > "$R/app.py"
cat > "$W/m.json" <<'EOF'
{"version":"1.0","docs":[{"path":"d.md","mode":"spec-first","claims":[
 {"id":"C-001","text":"c","evidence":[{"type":"code","pattern":"C_1a2b","scope":""}]}
]}]}
EOF
"$PY" -c "import sys;from rlm_docsync.cli import main;sys.argv=['docsync','run','--manifest',r'$(winp "$W/m.json")','--repo',r'$(winp "$R")','--output',r'$(winp "$W/out")'];raise SystemExit(main())" >/dev/null 2>&1
PK="$(ls "$W/out"/evidence-pack-*.json 2>/dev/null | head -1)"
"$PY" -c "import sys,json;d=json.load(open(r'$(winp "$PK")',encoding='utf-8'));c=d['results'][0];e=c['evidence'][0];sys.exit(0 if all(k in c for k in('claim_id','status','claim_text','evidence')) and all(k in e for k in('source_type','path','line','matched')) and d.get('manifest_hash') and d.get('immutability_proof',{}).get('root_hash') else 1)" \
  && ok "fresh pack has doc_lens contract keys" || no "pack shape drifted"
"$PY" -c "import sys;from rlm_docsync.cli import main;sys.argv=['docsync','verify','--pack',r'$(winp "$ROOT/examples/example-evidence-pack.json")'];raise SystemExit(main())" >/dev/null 2>&1
[ $? -eq 0 ] && ok "shipped example pack still verifies" || no "example pack broke"
rm -rf "$W"

echo ""; echo "GATE: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
