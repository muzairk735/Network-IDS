#!/usr/bin/env bash
# Stop everything the LayerGuard demos may have left running:
#   * the Streamlit dashboard (and frees port 8501)
#   * ./demo.sh / replays / PCAP analyses        (python -m layerguard ...)
#   * the live listener                          (sudo ... python -m layerguard --live lo)
#   * the live attack demo and its helper servers (sudo ... python -m livedemo)
#
# Use it when you closed a terminal without pressing Ctrl+C, or when you see
# "Port 8501 is already in use".   Usage:   ./stop_demo.sh
#
# How: first we send the same signal as Ctrl+C (SIGINT), so LayerGuard can
# save its final numbers. Anything still running after 5 seconds is stopped
# with SIGTERM, and finally SIGKILL.
# Processes started with sudo belong to root; only sudo can stop those, so
# for them the script runs "sudo pkill" (sudo will ask for your password).

# Patterns are matched against each process's full command line. They start
# with "^...python" so that only Python programs match, never e.g. a terminal
# whose command merely MENTIONS these words.
PY='^[^ ]*python[0-9.]* '
PATTERNS=(
    "${PY}(-m )?[^ ]*streamlit run dashboard/app.py"
    "${PY}-m layerguard"
    "${PY}-m livedemo"
)
ROOT_PATTERNS=("${PY}-m layerguard" "${PY}-m livedemo")
PORT=8501

# PIDs (process numbers) of our processes that belong to user $1
find_pids() {
    for pattern in "${PATTERNS[@]}"; do
        pgrep -u "$1" -f -- "$pattern"
    done | sort -u
}

# --- 1. processes started WITHOUT sudo (they belong to you) ----------------
pids=$(find_pids "$(id -u)")
if [ -n "$pids" ]; then
    echo "Stopping your processes:"
    ps -o pid=,args= -p $pids | sed 's/^/   /'
    kill -INT $pids 2>/dev/null
    for _ in 1 2 3 4 5; do
        sleep 1
        pids=$(find_pids "$(id -u)")
        [ -z "$pids" ] && break
    done
    if [ -n "$pids" ]; then
        echo "Still running after 5 s, stopping them harder."
        kill -TERM $pids 2>/dev/null; sleep 2
        pids=$(find_pids "$(id -u)")
        [ -n "$pids" ] && kill -KILL $pids 2>/dev/null
    fi
else
    echo "No dashboard / replay / demo processes of yours are running."
fi

# --- 2. processes started WITH sudo (they belong to root) ------------------
root_pids=$(find_pids root)
if [ -n "$root_pids" ]; then
    echo
    echo "These were started with sudo (live listener / live attack demo):"
    ps -o pid=,args= -p $root_pids | sed 's/^/   /'
    echo "Stopping them needs sudo (it may ask for your Linux password):"
    for pattern in "${ROOT_PATTERNS[@]}"; do
        echo "   sudo pkill -INT -f '$pattern'"
        sudo pkill -INT -f -- "$pattern"
    done
    sleep 3
    if [ -n "$(find_pids root)" ]; then
        echo "Some are still running; stopping them with SIGKILL."
        for pattern in "${ROOT_PATTERNS[@]}"; do
            sudo pkill -KILL -f -- "$pattern"
        done
    fi
fi

# --- 3. is the dashboard port free now? ------------------------------------
echo
if ss -ltn "sport = :$PORT" | grep -q LISTEN; then
    echo "Port $PORT is STILL in use by:"
    ss -ltnp "sport = :$PORT" | sed 's/^/   /'
    echo "If it shows no program name, it belongs to another user (or to Windows:"
    echo "WSL shares localhost with Windows). Use another port:  ./demo.sh --port 8502"
    exit 1
fi
echo "Port $PORT is free. Everything is stopped."
