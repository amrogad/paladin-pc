#!/usr/bin/env bash
# Loads everyday sites through the Paladin proxy, the way Edge does, and flags any that break.
# Usage: scripts/check-sites.sh [port]   (default 8787, the installed service)
# Run it before installing a new build. Exit code 1 means something to look at.

port="${1:-8787}"
# A test proxy on another port ('paladin proxy <port>') signs with its own throwaway certificate.
insecure=()
[[ "$port" != 8787 ]] && insecure=(-k)
ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 Edg/142.0.0.0"
marker='name="paladin" content="notice"'

open_sites=(
  https://chatgpt.com/
  https://claude.ai/login
  https://gemini.google.com/
  https://aistudio.google.com/
  "https://www.google.com/search?q=weather+cairo"
  https://www.youtube.com/
  https://github.com/
  https://stackoverflow.com/questions
  https://www.reddit.com/r/FlutterDev/
  https://fitgirl-repacks.site/
  https://store.steampowered.com/
)
blocked_sites=(
  https://www.pornhub.com/
  https://www.reddit.com/r/nsfw/
  https://old.reddit.com/
)

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
bad=0

fetch() {
  curl -s -o "$tmp" -w '%{http_code} %{size_download} %{http_connect}' --max-time 25 --compressed --ssl-no-revoke "${insecure[@]}" \
    -x "http://127.0.0.1:$port" -A "$ua" \
    -H 'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8' \
    -H 'Accept-Encoding: gzip, deflate, br, zstd' \
    -H 'Accept-Language: en-US,en;q=0.9' \
    "$1"
}

for url in "${open_sites[@]}"; do
  read -r code size connect <<<"$(fetch "$url")"
  if grep -q "$marker" "$tmp" 2>/dev/null; then
    echo "BROKEN  $url  Paladin page: $(grep -o '<h1>[^<]*' "$tmp" | head -1 | cut -c5-)"
    bad=1
  elif [[ "$code" == 000 || "$code" == 5* || ("$size" == 0 && "$code" != 3*) ]]; then
    echo "BROKEN  $url  status $code, $size bytes"
    bad=1
  else
    echo "ok      $url  ($code, $size bytes)"
  fi
done

for url in "${blocked_sites[@]}"; do
  read -r code size connect <<<"$(fetch "$url")"
  if grep -q "$marker" "$tmp" 2>/dev/null || [[ "$connect" == 403 ]]; then
    echo "ok      $url  blocked"
  else
    echo "LEAK    $url  status $code, $size bytes"
    bad=1
  fi
done

exit $bad
