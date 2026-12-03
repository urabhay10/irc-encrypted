#!/usr/bin/env bash
# Samples system state every 10 s until results_long/.done exists.
OUT=$(dirname "$0")/results_long
prev=$(grep '^cpu[0-9]' /proc/stat)
[ -s "$OUT/monitor.csv" ] || echo "t,load1,ac,temp_mC,freq4_kHz,freq6_kHz,busy_pct_cpu0..15" > "$OUT/monitor.csv"   # append, never truncate
while [ ! -f "$OUT/.done" ]; do sleep 10
  cur=$(grep '^cpu[0-9]' /proc/stat)
  busy=$(paste -d' ' <(echo "$prev") <(echo "$cur") | awk '{t1=0;for(i=2;i<=11;i++)t1+=$i; t2=0;for(i=13;i<=22;i++)t2+=$i;
         id=($16+$17)-($5+$6); dt=t2-t1; printf "%s%.0f", (NR>1?";":""), (dt>0?100*(1-id/dt):0)}')
  prev=$cur
  echo "$(date +%s),$(cut -d' ' -f1 /proc/loadavg),$(cat /sys/class/power_supply/ACAD/online),$(cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null),$(cat /sys/devices/system/cpu/cpu4/cpufreq/scaling_cur_freq),$(cat /sys/devices/system/cpu/cpu6/cpufreq/scaling_cur_freq),$busy" >> "$OUT/monitor.csv"
done
