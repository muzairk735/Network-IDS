#!/usr/bin/env bash
# Task 3: check our rules with Suricata's configuration test mode (-T) and
# prove that ARP / Ethernet rules cannot be loaded. No sudo needed.
# Output is saved in experiments/suricata/tests/validation_output.txt
cd "$(dirname "$0")/../.." || exit 1
LOG=$(mktemp -d)
OUT=experiments/suricata/tests/validation_output.txt
run() {   # $1 = title, rest = extra suricata args
  title=$1; shift
  echo "=== $title"
  echo "\$ suricata -T -c /etc/suricata/suricata.yaml $* -l <tmp> --set unix-command.enabled=no"
  suricata -v -T -c /etc/suricata/suricata.yaml "$@" -l "$LOG" --set unix-command.enabled=no 2>&1 \
    | grep -E "^(E|W|Error|Warning)|rules successfully loaded|successfully loaded. Exiting" \
    | grep -v "Hyperscan cache folder"
  echo "exit code: ${PIPESTATUS[0]}"
  echo
}
{
  suricata -V
  echo
  run "our LayerGuard-equivalent rules" -S experiments/suricata/layerguard_equivalent.rules
  run "an ARP rule" -S experiments/suricata/tests/arp_rule_attempt.rules
  run "an ARP rule, with the ARP 'detection' switches the error message mentions turned on" \
      -S experiments/suricata/tests/arp_rule_attempt.rules \
      --set app-layer.protocols.arp.enabled=yes --set app-layer.protocols.arp.detection-enabled=yes
  run "an Ethernet rule" -S experiments/suricata/tests/ether_rule_attempt.rules
} | tee "$OUT"
rm -rf "$LOG"
