#!/usr/bin/env bash
# One-command onsite environment bootstrap & self-check for 2nd OpenHarmony CTF Finals
# Run as regular user `ohctf` (NOT root!) during pre-contest debugging phase.
set -euo pipefail

if [[ "$(id -u)" -eq 0 ]]; then
  echo "[ERROR] Please exit root first and run as user 'ohctf' (avoid root-owned venv/cookies)." >&2
  exit 1
fi

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_DIR"
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy

echo "=== [1/6] Setting up Python venv via uv (Tsinghua PyPI mirror) ==="
if [[ ! -d ".venv" ]]; then
  uv venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate
uv pip install -e .

echo "=== [2/6] Running offline unit self-test ==="
python -m unittest tests.test_onsite_hardening -q
echo "[OK] Core onsite hardening tests passed."

echo "=== [3/6] Generating config.finals_game7.yaml & config.test_game6.yaml ==="
cp -f config.onsite.example.yaml config.finals_game7.yaml
sed -e 's|runs/onsite_finals|runs/test_game6|g' \
    -e 's|~/openharmony_target|~/openharmony_target_test|g' \
    -e 's|game_id: 7|game_id: 6|g' \
    -e 's|max_total_budget: 2600.0|max_total_budget: 300.0|g' \
    config.finals_game7.yaml > config.test_game6.yaml
echo "[OK] Generated config.test_game6.yaml and config.finals_game7.yaml"

echo "=== [4/6] Checking pre-deployed archives & test repos ==="
if [[ -f ~/target.tar.zst.enc.sha256 ]]; then
  (cd ~ && sha256sum -c target.tar.zst.enc.sha256)
else
  echo "[WARN] ~/target.tar.zst.enc.sha256 not found (skipping)."
fi
if [[ -f ~/demo.tar.zst.enc ]]; then
  rm -rf ~/demo_check && mkdir -p ~/demo_check
  openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -pass pass:demo123 -in ~/demo.tar.zst.enc \
    | zstd -d -T0 | tar -xf - -C ~/demo_check
  git -C ~/demo_check/demo_repo log -1 --oneline
  rm -rf ~/demo_check
  echo "[OK] Decrypt pipeline (openssl|zstd|tar) verified."
fi
if [[ -d ~/openharmony_target_test ]]; then
  ls -la ~/openharmony_target_test
fi

echo "=== [5/6] Gateway API key & connectivity check ==="
if [[ ! -f ".env" ]]; then
  read -r -s -p "Enter team LLM Gateway API Key (ONSITE_LLM_API_KEY): " GW_KEY
  echo ""
  if [[ -n "$GW_KEY" ]]; then
    umask 077
    printf 'ONSITE_LLM_API_KEY=%s\n' "$GW_KEY" > .env
    echo "[OK] Saved .env (chmod 600)."
  fi
fi
if [[ -f ".env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source .env
  set +a
  for mdl in glm-5.3 deepseek-v4-pro-0813 deepseek-v4.1-flash-1214 glm-5.4; do
    echo -n "  Testing $mdl ... "
    resp="$(curl -sS --max-time 20 http://openharmonyctf.tsinghua.edu.cn/v1/chat/completions \
      -H "Content-Type: application/json" \
      -H "Authorization: Bearer ${ONSITE_LLM_API_KEY:-}" \
      -d "{\"model\":\"${mdl}\",\"messages\":[{\"role\":\"user\",\"content\":\"ping\"}],\"max_tokens\":16}" || true)"
    if echo "$resp" | grep -q '"choices"'; then
      echo "OK"
    else
      echo "FAILED: ${resp:0:140}"
    fi
  done
fi

echo "=== [6/6] Platform login check ==="
if [[ ! -f ~/.cache/harmony_ctf_platform/agent.cookies ]]; then
  read -r -p "Platform username (leave empty to skip login): " PLAT_USER
  if [[ -n "$PLAT_USER" ]]; then
    read -r -s -p "Platform password: " PLAT_PW
    echo ""
    ARKHOUND_LOGIN_PW="$PLAT_PW" python -m arkhound.cli -c config.test_game6.yaml \
      platform login --username "$PLAT_USER" --password-env ARKHOUND_LOGIN_PW
    unset PLAT_PW
  fi
fi
if [[ -f ~/.cache/harmony_ctf_platform/agent.cookies ]]; then
  python -m arkhound.cli -c config.test_game6.yaml platform details 6 | head -n 35 || true
fi

cat <<'EOF'

===========================================================================
READY! Next commands:

1) Test Contest (Game 6, ~/openharmony_target_test) — DRY-RUN first:
   cd ~/ArkHound && source .venv/bin/activate && set -a && source .env && set +a
   python -m arkhound.cli -c config.test_game6.yaml onsite-run \
     --game-id 6 --output-dir ~/openharmony_target_test --skip-decrypt \
     --max-nodes 30 --max-waves 1 --concurrency 4

2) Test Contest (Game 6) — LIVE submission verification:
   python -m arkhound.cli -c config.test_game6.yaml onsite-run \
     --game-id 6 --output-dir ~/openharmony_target_test --skip-decrypt \
     --max-nodes 35 --max-waves 2 --concurrency 4 --live

3) Tomorrow Official Finals (Game 7, run inside `tmux new -s finals` at 08:50):
   cd ~/ArkHound && source .venv/bin/activate && set -a && source .env && set +a
   unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY
   python -m arkhound.cli -c config.finals_game7.yaml onsite-run \
     --game-id 7 --archive ~/target.tar.zst.enc \
     --sha256-file ~/target.tar.zst.enc.sha256 \
     --output-dir ~/openharmony_target --poll-interval 10 \
     --zstd-threads 2 --concurrency 4 --max-nodes 45 --max-waves 3 \
     --live 2>&1 | tee -a ~/arkhound_finals_console.log
===========================================================================
EOF
