#!/bin/sh
# QGuard end-to-end demo - run on the QNX 8.0 target as root:
#
#   cd /tmp/qguard && sh demo.sh            (LEARN=12 PHASE=5 are the defaults)
#
# Starts the gateway, four ECU processes at realistic priorities and periods,
# lets QGuard learn normal traffic, then runs six attacks and shows what was
# blocked and what it cost the safety-critical brake ECU.
#
# Open a second ssh session and run `sh qgtop.sh` for a live dashboard.
#
# SPDX-License-Identifier: MIT

cd "$(dirname "$0")" || exit 1
HERE=$(pwd)
LEARN=${LEARN:-12}
PHASE=${PHASE:-5}

if [ "$(id -u)" != "0" ]; then
    echo "run as root: ECU processes start as root and drop to their own uid"
    exit 1
fi

banner() {
    echo
    echo "=================================================================="
    echo " $1"
    echo "=================================================================="
}

ECU_PIDS=""
QG=""
cleanup() {
    [ -n "$ECU_PIDS" ] && kill -INT $ECU_PIDS 2>/dev/null
    [ -n "$ECU_PIDS" ] && sleep 1
    [ -n "$QG" ] && kill -TERM "$QG" 2>/dev/null
    ECU_PIDS=""; QG=""
}
# EXIT as well: a demo that fails half-way must not leave ECUs running
trap cleanup EXIT
trap 'exit 130' INT TERM

# qguardd refuses policy files a non-root user could modify
chmod 0644 vehicle.policy vehicle-lockdown.policy 2>/dev/null

banner "1. start qguardd (enforce mode, ${LEARN}s learning window)"
./qguardd -p vehicle.policy -l "$LEARN" -m enforce &
QG=$!
sleep 1
ls -l /dev/qguard/ /dev/name/local/qguard

banner "2. start ECUs - each is its own process, uid and priority"
#           name        ecu  id     period  prio uid   compromise mode
./ecu_sim -n brake_ecu  -e 2 -i 0x0A0 -t 5   -p 40 -u 2002 -r 0 &
ECU_PIDS="$ECU_PIDS $!"
./ecu_sim -n engine_ecu -e 1 -i 0x110 -t 10  -p 30 -u 1001 -r 0 -C burst &
ENGINE=$!; ECU_PIDS="$ECU_PIDS $ENGINE"
./ecu_sim -n door_ecu   -e 3 -i 0x320 -t 100 -p 15 -u 3003 -r 0 -C fuzz &
DOOR=$!; ECU_PIDS="$ECU_PIDS $DOOR"
./ecu_sim -n head_unit  -e 4 -i 0x510 -t 50  -p 12 -u 4004 -r 0 &
ECU_PIDS="$ECU_PIDS $!"

sleep $((LEARN + 2))
banner "3. learned baseline - normal traffic only"
cat /dev/qguard/stats

banner "4. ATTACK: DoS flood from a compromised head unit (prio 10, max rate)"
./qg_attack -m flood -s "$PHASE"
echo; echo "-> brake latency under flood (look at the chassis row):"
cat /dev/qguard/stats | tail -6

banner "5. ATTACK: spoofing - head unit sends the brake id / claims to be brake ECU"
./qg_attack -m spoof -s "$PHASE"

banner "6. ATTACK: rogue process with the brake ECU's uid injects brake frames"
./qg_attack -m inject -s "$PHASE"

banner "7. ATTACK: reconnaissance scan of all 2048 identifiers"
./qg_attack -m scan -s 3

banner "8. COMPROMISE: door ECU firmware starts fuzzing its own payload"
kill -USR1 "$DOOR"; sleep "$PHASE"; kill -USR1 "$DOOR"

banner "9. COMPROMISE: engine ECU firmware injects extra frames between real ones"
kill -USR1 "$ENGINE"; sleep "$PHASE"; kill -USR1 "$ENGINE"
sleep 1

banner "10. security events (newest first)"
head -n 20 /dev/qguard/events
echo; echo "-> the same events as JSON Lines for a vehicle SOC (first 2 records):"
head -n 2 /dev/qguard/events.json

banner "11. runtime policy swap - lockdown while driving, no restart"
echo "reload $HERE/vehicle-lockdown.policy" > /dev/qguard/control
cat /dev/qguard/control
sleep 2

banner "12. hardening: reload outside the policy directory is refused"
echo "reload /etc/passwd" > /dev/qguard/control
cat /dev/qguard/control
echo "-> every control command is audited on qguardd's stderr with pid/uid"

banner "13. final results"
kill -INT $ECU_PIDS
wait $ECU_PIDS 2>/dev/null
ECU_PIDS=""
echo
cat /dev/qguard/stats
kill -TERM "$QG" 2>/dev/null
wait "$QG" 2>/dev/null
QG=""
echo
echo "Done. What to look for:"
echo "  - brake_ecu final line: miss=0 and p99 RTT far below its 5 ms period"
echo "  - every attack class appears under BLOCKED BY"
echo "  - the stats header shows the SHA-256 of the policy actually enforced"
echo "  - brake/engine/door lines show drop=0 outside their compromise windows"
echo "    (head_unit drops during the flood are its own group budget being"
echo "     exhausted by the attacker sharing it - by design)"
