#!/usr/bin/env bash
# Install NEXUS Sec Kit on macOS/Linux: makes the tools runnable from any terminal.
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
BIN="${1:-$HOME/.local/bin}"
mkdir -p "$BIN"
declare -a TOOLS=(portpeek subhunt hashforge certsentry exifscrape userscout)
for t in "${TOOLS[@]}"; do
  chmod +x "$DIR/$t/$t.py"
  ln -sf "$DIR/$t/$t.py" "$BIN/$t"
done
echo "Linked ${TOOLS[*]} into $BIN"
case ":$PATH:" in
  *":$BIN:"*) echo "$BIN is already on your PATH. You're ready: try  portpeek --help" ;;
  *) echo "Add $BIN to your PATH, then restart Terminal:"
     echo "  echo 'export PATH=\"$BIN:\$PATH\"' >> ~/.zshrc" ;;
esac
